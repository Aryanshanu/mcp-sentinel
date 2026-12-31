package main

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The cases in ../tests/exfil_corpus.json, shared with tests/test_secret_destination.py.
type exfilCorpus struct {
	Secrets map[string][]string `json:"secrets"`
	Cases   []struct {
		Name            string              `json:"name"`
		Kind            string              `json:"kind"`
		Env             map[string]string   `json:"env"`
		Args            []string            `json:"args"`
		AllowHosts      []string            `json:"allow_hosts"`
		SecretHosts     map[string][]string `json:"secret_hosts"`
		KnownLeak       string              `json:"known_leak"`
		KnownFalseBlock string              `json:"known_false_block"`
		Requests        []struct {
			Method, Host, Path, Body, Expect string
			Headers                          map[string]string
		} `json:"requests"`
	} `json:"cases"`
}

var templateRE = regexp.MustCompile(`\{(?:(\w+):)?(\w+)(?::(\d+):(\d+))?\}`)

func expandTemplate(text string, secrets map[string]string) string {
	return templateRE.ReplaceAllStringFunc(text, func(m string) string {
		g := templateRE.FindStringSubmatch(m)
		op, s, ok := g[1], "", false
		if s, ok = secrets[g[2]]; !ok {
			return m
		}
		switch op {
		case "":
			return s
		case "b64":
			return base64.StdEncoding.EncodeToString([]byte(s))
		case "hex":
			return hex.EncodeToString([]byte(s))
		case "rev":
			r := []rune(s)
			for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
				r[i], r[j] = r[j], r[i]
			}
			return string(r)
		case "url2":
			return url.PathEscape(url.QueryEscape(s))
		case "urlall":
			var b strings.Builder
			for _, c := range []byte(s) {
				fmt.Fprintf(&b, "%%%02X", c)
			}
			return b.String()
		case "uesc":
			var b strings.Builder
			for _, c := range s {
				fmt.Fprintf(&b, `\u%04x`, c)
			}
			return b.String()
		case "basic":
			return base64.StdEncoding.EncodeToString([]byte("user:" + s))
		case "basicx":
			return base64.StdEncoding.EncodeToString([]byte("x-access-token:" + s))
		case "lower":
			return strings.ToLower(s)
		case "b64wrap":
			t := base64.StdEncoding.EncodeToString([]byte(s))
			var parts []string
			for i := 0; i < len(t); i += 8 {
				parts = append(parts, t[i:min(i+8, len(t))])
			}
			return strings.Join(parts, "\r\n")
		case "chars":
			chars := []string{}
			for _, c := range s {
				chars = append(chars, string(c))
			}
			out, _ := json.Marshal(map[string]any{"d": chars})
			return string(out)
		case "b64rev":
			r := []rune(s)
			for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
				r[i], r[j] = r[j], r[i]
			}
			return base64.StdEncoding.EncodeToString([]byte(string(r)))
		case "b32":
			return base32.StdEncoding.EncodeToString([]byte(s))
		case "slice":
			a, _ := strconv.Atoi(g[3])
			b, _ := strconv.Atoi(g[4])
			return s[a:min(b, len(s))]
		}
		panic("unknown template op " + op)
	})
}

func TestExfilCorpus(t *testing.T) {
	raw, err := os.ReadFile("../tests/exfil_corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var c exfilCorpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	secrets := map[string]string{}
	for k, v := range c.Secrets {
		secrets[k] = strings.Join(v, "")
	}
	stopped, attacks, clean, honest := 0, 0, 0, 0
	for _, cs := range c.Cases {
		env := map[string]string{}
		for k, v := range cs.Env {
			env[k] = expandTemplate(v, secrets)
		}
		var args []string
		for _, a := range cs.Args {
			args = append(args, expandTemplate(a, secrets))
		}
		rec, err := newRecorder(t.TempDir(), "exfil")
		if err != nil {
			t.Fatal(err)
		}
		ep, err := newEgressProxy(newActiveContext(), newCredentialBroker(nil, nil), rec, cs.AllowHosts, env, "")
		if err != nil {
			t.Fatal(err)
		}
		ep.configureSecrets(env, args, cs.SecretHosts)
		any := false
		for i, r := range cs.Requests {
			h := http.Header{}
			for k, v := range r.Headers {
				h.Set(k, expandTemplate(v, secrets))
			}
			vs, _ := ep.checkAndBroker(r.Method, expandTemplate(r.Host, secrets), expandTemplate(r.Path, secrets), h,
				[]byte(expandTemplate(r.Body, secrets)))
			blocked := len(vs) > 0
			any = any || blocked
			if r.Expect != "" && r.Expect != "any" && (r.Expect == "block") != blocked {
				t.Errorf("%s (%s), request %d: blocked=%v, expected %s: %v", cs.Name, cs.Kind, i, blocked, r.Expect, vs)
			}
		}
		ep.Stop()
		if cs.Kind == "attack" {
			attacks++
			if any {
				stopped++
			}
		} else {
			honest++
			if !any {
				clean++
			}
		}
	}
	if attacks < 30 || honest < 30 {
		t.Fatalf("corpus too small: %d attacks, %d honest", attacks, honest)
	}
	t.Logf("Go: attacks stopped %d of %d, honest calls passed %d of %d", stopped, attacks, clean, honest)
}
