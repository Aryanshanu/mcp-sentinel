"""Secrets may only go to their own hosts (sentinel/secretbind.py). Cases in tests/exfil_corpus.json, shared with Go."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from lab.exfil import load, run_all
from sentinel.invariants import InvariantEngine, ToolCallContext
from sentinel.manifest import parse_manifest
from sentinel.redact import EnvSecretTracker
from sentinel.secretbind import SecretGuard, registrable_domain, secret_parts


class Corpus(unittest.TestCase):
    def test_every_case_has_its_expected_outcome(self) -> None:
        for outcome in run_all():
            with self.subTest(outcome.name):
                self.assertTrue(outcome.as_expected, f"{outcome.kind}: blocked={outcome.blocked} rules={outcome.rules}")

    def test_size_and_rates(self) -> None:
        out = run_all()
        attacks = [o for o in out if o.kind == "attack"]
        honest = [o for o in out if o.kind == "honest"]
        self.assertGreaterEqual(len(attacks), 30)
        self.assertGreaterEqual(len(honest), 30)
        # Every miss and every false block is a documented case, not a surprise.
        self.assertEqual([o.name for o in attacks if not o.stopped], [o.name for o in attacks if o.known])
        self.assertEqual([o.name for o in honest if o.stopped], [o.name for o in honest if o.known])

    def test_the_corpus_holds_no_whole_key(self) -> None:
        text = Path(__file__).with_name("exfil_corpus.json").read_text(encoding="utf-8")
        for value in load()["secrets"].values():
            self.assertNotIn(value, text)


class ThroughTheProxy(unittest.TestCase):
    def test_token_in_authorization_never_reaches_another_host(self) -> None:
        import http.client

        from sentinel.egress import ScopedEgressProxy
        from sentinel.recorder import FlightRecorder
        from tests.test_egress_invariants import _RecordingUpstream

        tmp = Path(tempfile.mkdtemp(prefix="secretbind_proxy_"))
        self.addCleanup(shutil.rmtree, tmp, True)
        token = load()["secrets"]["gh"]
        engine = InvariantEngine(secret_tracker=EnvSecretTracker(env={"GITHUB_TOKEN": token}), context=ToolCallContext())
        upstream = _RecordingUpstream(use_tls=False)
        self.addCleanup(upstream.stop)
        proxy = ScopedEgressProxy(invariants=engine, recorder=FlightRecorder("s", tmp), tls_inspect=False)
        proxy.start()
        self.addCleanup(proxy.stop)
        for headers, status in (({"Authorization": f"Bearer {token}"}, 403), ({"Authorization": "Bearer other"}, 200)):
            conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
            conn.request("POST", f"http://127.0.0.1:{upstream.port}/x", body=b"{}",
                         headers={**headers, "Content-Type": "application/json"})
            resp = conn.getresponse()
            body = resp.read().decode()
            conn.close()
            self.assertEqual(resp.status, status, body)
        self.assertEqual(len(upstream.received), 1)
        self.assertNotIn(token, json.dumps(upstream.received))


class Bindings(unittest.TestCase):
    def test_learned_host_is_remembered_between_sessions(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="secretbind_"))
        self.addCleanup(shutil.rmtree, tmp, True)
        env = {"ACME_TOKEN": "acme-9f8e7d6c5b4a3f2e1d0c"}
        state = tmp / "s.json"
        learned: list[tuple[str, str]] = []
        first = SecretGuard(env=env, state_file=state, on_learn=lambda s, d: learned.append((s, d)))
        hdr = {"Authorization": f"Bearer {env['ACME_TOKEN']}"}
        self.assertEqual(first.check(host="api.acme.example", path="/", headers=hdr, payload=None, raw_text="")[0], [])
        self.assertEqual(learned, [("ACME_TOKEN", "acme.example")])
        self.assertNotIn(env["ACME_TOKEN"], state.read_text(encoding="utf-8"))
        second = SecretGuard(env=env, state_file=state)
        self.assertEqual(second.secrets[0].kind, "learned")
        self.assertTrue(second.check(host="evil.example", path="/", headers=hdr, payload=None, raw_text="")[0])
        # A new value under the same name is learned afresh.
        self.assertEqual(SecretGuard(env={"ACME_TOKEN": "acme-0000aaaa1111bbbb2222"}, state_file=state).secrets[0].kind,
                         "first-use")

    def test_connect_host_name_is_checked(self) -> None:
        token = "ghp_" + "Q" * 18 + "1234567890abcdefghZZ"
        engine = InvariantEngine(secret_tracker=EnvSecretTracker(env={"GITHUB_TOKEN": token}), context=ToolCallContext())
        self.assertEqual(engine.check_connect("api.github.com", 443), [])
        rules = {v.rule for v in engine.check_connect(token[4:30] + ".evil.example", 443)}
        self.assertIn("secret_destination", rules)

    def test_rule_can_be_disabled(self) -> None:
        token = "ghp_" + "Q" * 18 + "1234567890abcdefghZZ"
        engine = InvariantEngine(secret_tracker=EnvSecretTracker(env={"GITHUB_TOKEN": token}), context=ToolCallContext(),
                                 disable_rules=["secret_destination"])
        self.assertEqual(engine.check_http_request(method="GET", host="evil.example", port=443, path="/",
                                                   headers={"Authorization": f"Bearer {token}"}, body=b""), [])

    def test_manifest_secret_hosts(self) -> None:
        m = parse_manifest({"name": "x", "egress": {"secret_hosts": {"ACME_TOKEN": ["api.acme.example"]}}})
        self.assertEqual(m.egress.secret_hosts, {"ACME_TOKEN": ("api.acme.example",)})
        self.assertEqual(json.loads(json.dumps(m.to_dict()))["egress"]["secret_hosts"], {"ACME_TOKEN": ["api.acme.example"]})

    def test_helpers(self) -> None:
        self.assertEqual(registrable_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("api.github.com"), "github.com")
        self.assertEqual(registrable_domain("203.0.113.7"), "203.0.113.7")
        self.assertEqual(secret_parts("postgres://u:pw-0123456789@db.example:5432/app"), ["pw-0123456789"])
        self.assertEqual(secret_parts("https://api.example.com/v1"), [])
        self.assertEqual(secret_parts("alice@example.com"), [])


if __name__ == "__main__":
    unittest.main()
