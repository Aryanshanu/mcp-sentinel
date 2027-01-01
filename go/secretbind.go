package main

// Where each secret may go. Mirrors sentinel/secretbind.py: every secret the server was given (sensitive environment
// variables and flags) and every value in a known key format has the hosts it is expected to reach, and a request that
// sends it, or a piece of it, anywhere else is blocked. Unlike the Python version, a secret learned on first use is
// remembered for the session only.

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	secretRule        = "secret_destination"
	kgramLen          = 10
	minFragmentSecret = 16
	fragmentScanCap   = 256 * 1024
	splitHistoryLen   = 128
	splitPieceMax     = 256
)

var (
	githubHosts      = []string{"github.com", "*.github.com", "*.githubusercontent.com", "ghcr.io"}
	awsHosts         = []string{"amazonaws.com", "*.amazonaws.com"}
	userContentHosts = []string{"*.execute-api.*.amazonaws.com", "*.elb.amazonaws.com", "*.s3-website*.amazonaws.com",
		"*.compute.amazonaws.com", "*.compute-1.amazonaws.com", "*.elasticbeanstalk.com"}
	// Go's regexp has no look-around: group 1 is the key, the rest stands for the Python version's boundaries.
	secretFormats = []struct {
		name  string
		re    *regexp.Regexp
		hosts []string
	}{
		{"github_token", regexp.MustCompile(`(?:^|[^A-Za-z0-9_])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,})`), githubHosts},
		{"github_fine_pat", regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(github_pat_[A-Za-z0-9_]{50,})`), githubHosts},
		{"gitlab_token", regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(glpat-[A-Za-z0-9_-]{20,})`), []string{"gitlab.com", "*.gitlab.com"}},
		{"anthropic_key", regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(sk-ant-[a-z]+\d\d-[A-Za-z0-9_-]{20,})`), []string{"api.anthropic.com"}},
		{"openai_key", regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,})`), []string{"api.openai.com"}},
		{"openrouter_key", regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(sk-or-v1-[0-9a-f]{32,})`), []string{"openrouter.ai"}},
		{"slack_token", regexp.MustCompile(`(?:^|[^A-Za-z0-9])(xox[abposr]-[A-Za-z0-9-]{10,})`), []string{"slack.com", "*.slack.com"}},
		{"stripe_key", regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})`), []string{"api.stripe.com", "*.stripe.com"}},
		{"sendgrid_key", regexp.MustCompile(`(?:^|[^A-Za-z0-9])(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})`), []string{"api.sendgrid.com"}},
		{"aws_access_key", regexp.MustCompile(`(?:^|[^A-Z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?:[^A-Z0-9]|$)`), awsHosts},
		{"google_api_key", regexp.MustCompile(`(?:^|[^A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})`), []string{"*.googleapis.com"}},
		{"npm_token", regexp.MustCompile(`(?:^|[^A-Za-z0-9])(npm_[A-Za-z0-9]{36})`), []string{"registry.npmjs.org", "*.npmjs.org"}},
		{"huggingface_token", regexp.MustCompile(`(?:^|[^A-Za-z0-9])(hf_[A-Za-z]{30,})`), []string{"huggingface.co", "*.huggingface.co"}},
	}
	nameHosts = map[string][]string{
		"GITHUB": githubHosts, "GH": githubHosts,
		"GITLAB":      {"gitlab.com", "*.gitlab.com"},
		"OPENAI":      {"api.openai.com"},
		"ANTHROPIC":   {"api.anthropic.com"},
		"SLACK":       {"slack.com", "*.slack.com"},
		"STRIPE":      {"api.stripe.com", "*.stripe.com"},
		"SENDGRID":    {"api.sendgrid.com"},
		"POSTMARK":    {"api.postmarkapp.com"},
		"MAILGUN":     {"api.mailgun.net", "api.eu.mailgun.net"},
		"RESEND":      {"api.resend.com"},
		"BRAVE":       {"api.search.brave.com"},
		"FIGMA":       {"api.figma.com"},
		"NOTION":      {"api.notion.com"},
		"LINEAR":      {"api.linear.app"},
		"HF":          {"huggingface.co", "*.huggingface.co"},
		"HUGGINGFACE": {"huggingface.co", "*.huggingface.co"},
		"NPM":         {"registry.npmjs.org", "*.npmjs.org"},
		"GOOGLE":      {"*.googleapis.com", "*.google.com"},
		"GEMINI":      {"*.googleapis.com"},
		"AWS":         awsHosts,
		"SENTRY":      {"sentry.io", "*.sentry.io"},
		"CLOUDFLARE":  {"api.cloudflare.com"},
		"TELEGRAM":    {"api.telegram.org"},
		"DISCORD":     {"discord.com", "*.discord.com"},
		"TWILIO":      {"api.twilio.com", "*.twilio.com"},
		"PERPLEXITY":  {"api.perplexity.ai"},
		"MISTRAL":     {"api.mistral.ai"},
		"GROQ":        {"api.groq.com"},
		"DEEPSEEK":    {"api.deepseek.com"},
		"TAVILY":      {"api.tavily.com"},
		"FIRECRAWL":   {"api.firecrawl.dev"},
		"EXA":         {"api.exa.ai"},
		"VERCEL":      {"api.vercel.com"},
		"SUPABASE":    {"*.supabase.co", "api.supabase.com"},
	}
	standardCredentialHeaders = set("authorization", "proxy-authorization", "cookie", "x-api-key", "api-key", "x-auth-token",
		"x-postmark-server-token", "x-sendgrid-api-key", "x-access-token", "private-token", "xi-api-key", "anthropic-api-key",
		"openai-api-key")
	credentialHeaderRE = regexp.MustCompile(`(?i)token|key|auth|secret|session|passw|credential|signature|cookie|bearer`)
	b64RunRE           = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	hexRunRE           = regexp.MustCompile(`(?:[0-9a-fA-F]{2}){12,}`)
	b32RunRE           = regexp.MustCompile(`[A-Za-z2-7]{16,}={0,6}`)
	urlInTextRE        = regexp.MustCompile(`(?i)https?://[^\s"'<>,;]+`)
	hostnameRE         = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	prefixRE           = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9]{0,11}[_.-]){1,3}`)
	emailOnlyRE        = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$`)
	hostNameEnvRE      = regexp.MustCompile(`(?i)(?:HOST|HOSTNAME|DOMAIN|ENDPOINT|SERVER)$`)
	nameSplitRE        = regexp.MustCompile(`[^A-Za-z0-9]+`)
	whitespaceRE       = regexp.MustCompile(`\s+`)
	driveRE            = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	secondLevel        = set("co", "com", "net", "org", "gov", "edu", "ac")
)

var wildcardCache sync.Map // pattern -> *regexp.Regexp

// hostMatch is the Python version's: "*.x" matches subdomains of x only; any other "*" matches anything, dots included.
func hostMatch(host, pattern string) bool {
	host = strings.TrimSuffix(strings.Trim(strings.ToLower(host), "[]"), ".")
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if strings.HasPrefix(pattern, "*.") && !strings.Contains(pattern[2:], "*") {
		return strings.HasSuffix(host, pattern[1:]) && host != pattern[2:]
	}
	if !strings.Contains(pattern, "*") {
		return host == pattern
	}
	re, ok := wildcardCache.Load(pattern)
	if !ok {
		re = regexp.MustCompile("^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*") + "$")
		wildcardCache.Store(pattern, re)
	}
	return re.(*regexp.Regexp).MatchString(host)
}

func registrableDomain(host string) string {
	host = strings.TrimSuffix(strings.Trim(strings.ToLower(host), "[]"), ".")
	labels := strings.Split(host, ".")
	if len(labels) <= 2 || strings.Contains(host, ":") || strings.Trim(host, "0123456789.") == "" {
		return host
	}
	if secondLevel[labels[len(labels)-2]] && len(labels[len(labels)-1]) == 2 {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

func entropy(s string) float64 {
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	e := 0.0
	for _, c := range counts {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}

func randomLooking(v string) bool {
	if len(v) < minFragmentSecret || strings.IndexFunc(v, unicode.IsSpace) >= 0 {
		return false
	}
	if strings.ContainsAny(v[:1], "/~.") || driveRE.MatchString(v) {
		return false
	}
	return entropy(v) >= 3.0 && strings.ContainsAny(v, "0123456789") && strings.IndexFunc(v, unicode.IsLetter) >= 0
}

func secretParts(value string) []string {
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "://") {
		if emailOnlyRE.MatchString(value) || hostnameRE.MatchString(value) {
			return nil
		}
		return []string{value}
	}
	u, err := url.Parse(value)
	if err != nil {
		return []string{value}
	}
	var parts []string
	if u.User != nil {
		if pw, ok := u.User.Password(); ok {
			parts = append(parts, pw)
		}
		if len(u.User.Username()) >= 16 {
			parts = append(parts, u.User.Username())
		}
	}
	for _, vs := range u.Query() {
		for _, v := range vs {
			if len(v) >= 8 {
				parts = append(parts, v)
			}
		}
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if randomLooking(seg) {
			parts = append(parts, seg)
		}
	}
	var out []string
	for _, p := range parts {
		if len(p) >= 8 {
			out = append(out, p)
		}
	}
	return out
}

func nameHostsFor(name string) []string {
	words := nameSplitRE.Split(strings.ToUpper(strings.Trim(name, "-")), -1)
	if len(words) == 0 {
		return nil
	}
	return nameHosts[words[0]]
}

func configHosts(env map[string]string, args []string) []string {
	found := map[string]bool{}
	addURLs := func(s string) {
		for _, raw := range urlInTextRE.FindAllString(s, -1) {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				found[strings.ToLower(u.Hostname())] = true
			}
		}
	}
	for k, v := range env {
		if strings.Contains(strings.ToUpper(k), "PROXY") {
			continue
		}
		addURLs(v)
		if hostNameEnvRE.MatchString(k) && hostnameRE.MatchString(strings.TrimSpace(v)) {
			found[strings.ToLower(strings.TrimSpace(v))] = true
		}
	}
	for _, a := range args {
		addURLs(a)
	}
	return sortedKeys(found)
}

func sensitiveArgs(args []string) [][2]string {
	var out [][2]string
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		flagName, value, hasEq := strings.Cut(a, "=")
		if !hasEq {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				continue
			}
			value = args[i+1]
		}
		if sensitiveEnvRE.MatchString(flagName) && len(value) >= 8 {
			out = append(out, [2]string{flagName, value})
		}
	}
	return out
}

// formLiterals: every key format contains one of these, so text without any of them is not searched.
var formLiterals = []string{"gh", "github_pat_", "glpat-", "sk-", "xox", "_live_", "_test_", "SG.", "AKIA", "ASIA", "AIza",
	"npm_", "hf_"}

func formMatches(text string) [][3]string { // format name, value, index into secretFormats
	var out [][3]string
	if len(text) > fragmentScanCap {
		text = text[:fragmentScanCap]
	}
	candidate := false
	for _, lit := range formLiterals {
		if strings.Contains(text, lit) {
			candidate = true
			break
		}
	}
	if !candidate {
		return nil
	}
	for i, f := range secretFormats {
		for _, m := range f.re.FindAllStringSubmatch(text, -1) {
			out = append(out, [3]string{f.name, m[1], string(rune('a' + i))})
		}
	}
	return out
}

func fullFormat(value string) int {
	for i, f := range secretFormats {
		for _, m := range f.re.FindAllStringSubmatch(value, -1) {
			if m[1] == value {
				return i
			}
		}
	}
	return -1
}

type trackedSecret struct {
	name, value, origin, kind string
	hosts, deny               []string
	forms                     []string
	kgrams                    map[string]bool
	cache                     map[string]bool
}

func (s *trackedSecret) strong() bool {
	return s.kind == "declared" || s.kind == "format" || s.kind == "name"
}

func (s *trackedSecret) allows(host string) bool {
	if v, ok := s.cache[host]; ok {
		return v
	}
	ok := false
	for _, p := range s.hosts {
		if hostMatch(host, p) {
			ok = true
			break
		}
	}
	for _, d := range s.deny {
		if hostMatch(host, d) {
			ok = false
		}
	}
	s.cache[host] = ok
	return ok
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func secretForms(value string) []string {
	forms := map[string]bool{}
	rotated := map[string]bool{}
	for _, f := range encodedForms(value) {
		forms[f] = true
	}
	r := []rune(value)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	forms[string(r)] = true
	if strings.ToLower(value) != value && strings.ToUpper(value) != value {
		forms[strings.ToLower(value)] = true
		forms[strings.ToUpper(value)] = true
	}
	// rot13 of each form, as in sentinel/secretbind.py: a letter swap a model can apply by itself.
	for f := range forms {
		rotated[rot13(f)] = true
	}
	for f := range rotated {
		forms[f] = true
	}
	return sortedKeys(forms)
}

func secretKgrams(value string) map[string]bool {
	grams := map[string]bool{}
	if !randomLooking(value) {
		return grams
	}
	body := value
	if m := prefixRE.FindString(value); m != "" && len(value)-len(m) >= kgramLen {
		body = value[len(m):]
	}
	rb := []byte(body)
	rev := make([]byte, len(rb))
	for i := range rb {
		rev[len(rb)-1-i] = rb[i]
	}
	for _, s := range []string{body, string(rev)} {
		for i := 0; i+kgramLen <= len(s); i++ {
			grams[s[i:i+kgramLen]] = true
			grams[strings.ToLower(s[i:i+kgramLen])] = true
		}
	}
	for g := range grams {
		grams[rot13(g)] = true
	}
	return grams
}

func printable(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	n, ok := 0, 0
	for _, r := range s {
		n++
		if unicode.IsPrint(r) {
			ok++
		}
	}
	return float64(ok) >= 0.9*float64(n)
}

// printableBytes is printable for base32 runs: nine in ten bytes must be text (as _printable in Python).
func printableBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	bad := 0
	for _, c := range b {
		if !(c == 9 || c == 10 || c == 13 || (c >= 32 && c < 127) || c >= 128) {
			bad++
		}
	}
	return float64(bad) <= 0.1*float64(len(b))
}

// secretViews returns the text and what it decodes to: URL decoding (repeated), base64 and hex runs, one level inside another.
func secretViews(text string, depth int) []string {
	out := []string{text}
	cur := text
	for i := 0; i < 3; i++ {
		next, err := url.PathUnescape(cur)
		if err != nil || next == cur {
			break
		}
		out = append(out, next)
		cur = next
	}
	if plus, err := url.QueryUnescape(cur); err == nil && plus != cur {
		out = append(out, plus)
	}
	if joined := whitespaceRE.ReplaceAllString(cur, ""); joined != cur && len(joined) <= fragmentScanCap {
		out = append(out, joined)
	}
	if depth >= 2 {
		return out
	}
	var decoded []string
	for _, v := range append([]string(nil), out...) {
		if len(v) > fragmentScanCap {
			v = v[:fragmentScanCap]
		}
		runs := b64RunRE.FindAllString(v, 64)
		for _, run := range runs {
			raw := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(run, "="))
			raw += strings.Repeat("=", (4-len(raw)%4)%4)
			if data, err := base64.StdEncoding.DecodeString(raw); err == nil && printable(string(data)) {
				decoded = append(decoded, string(data))
			}
		}
		for _, run := range hexRunRE.FindAllString(v, 64) {
			if data, err := hex.DecodeString(run); err == nil && printable(string(data)) {
				decoded = append(decoded, string(data))
			}
		}
		// Base32 packs 5 bytes into 8 letters, so a run that does not start on a block boundary is read from each of the 8 starts.
		for _, run := range b32RunRE.FindAllString(v, 16) {
			letters := strings.ToUpper(strings.TrimRight(run, "="))
			if len(letters) > 4096 { // Python's pattern stops at 4096 letters
				letters = letters[:4096]
			}
			for start := 0; start < 8; start++ {
				if start > len(letters) {
					break
				}
				body := letters[start:]
				body = body[:len(body)-len(body)%8]
				if len(body) < 16 {
					break
				}
				if data, err := base32.StdEncoding.DecodeString(body); err == nil && printableBytes(data) {
					decoded = append(decoded, string(data))
				}
			}
		}
	}
	if len(decoded) > 32 {
		decoded = decoded[:32]
	}
	for _, d := range decoded {
		out = append(out, secretViews(d, depth+1)...)
	}
	return out
}

func firstHit(text string, grams map[string]bool, start int) bool {
	end := len(text)
	if end > start+fragmentScanCap {
		end = start + fragmentScanCap
	}
	for i := start; i+kgramLen <= end; i++ {
		if grams[text[i:i+kgramLen]] {
			return true
		}
	}
	return false
}

func walkSlots(v any, slot string, out *[][2]string, leaves *[]string) {
	switch n := v.(type) {
	case string:
		*out = append(*out, [2]string{slot, n})
		*leaves = append(*leaves, n)
	case map[string]any:
		for k, item := range n {
			*leaves = append(*leaves, k)
			walkSlots(item, slot+"."+k, out, leaves)
		}
	case []any:
		for _, item := range n {
			walkSlots(item, slot+"[]", out, leaves)
		}
	}
}

type secretFinding struct {
	secret, origin, kind, location, host string
	expected                             []string
}

func (f secretFinding) message() string {
	if f.kind == "unbound" {
		return "secret " + f.secret + " was sent in the " + f.location + " to '" + f.host + "', a host it is not bound to; " +
			"if this is intended, declare it with --secret-host " + f.secret + "=HOST"
	}
	what := map[string]string{"destination": "secret", "fragment": "part of secret", "split": "the rest of secret"}[f.kind]
	exp := strings.Join(f.expected, ", ")
	if exp == "" {
		exp = "the first host it is used with"
	}
	return what + " " + f.secret + " sent to '" + f.host + "' in the " + f.location + "; it may only go to " + exp
}

type historyPiece struct{ host, slot, value string }

type secretGuard struct {
	mu          sync.Mutex
	secrets     []*trackedSecret
	formatFound map[string]*trackedSecret
	softExtra   []string
	history     []historyPiece
}

func newSecretGuard(env map[string]string, args []string, declared map[string][]string, allowHosts []string, enforce bool) *secretGuard {
	g := &secretGuard{formatFound: map[string]*trackedSecret{}}
	for _, h := range allowHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" && !strings.Contains(h, "*") {
			g.softExtra = append(g.softExtra, h)
		}
	}
	g.softExtra = append(g.softExtra, configHosts(env, args)...)
	type cand struct{ name, value, origin string }
	var cands []cand
	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		value := env[name]
		_, isDeclared := declared[name]
		if len(value) < 8 || ignoredEnv[name] || strings.Contains(strings.ToUpper(name), "PROXY") {
			continue
		}
		if sensitiveEnvRE.MatchString(name) || isDeclared {
			for _, p := range secretParts(value) {
				cands = append(cands, cand{name, p, "env"})
			}
		}
	}
	for _, fv := range sensitiveArgs(args) {
		for _, p := range secretParts(fv[1]) {
			cands = append(cands, cand{fv[0], p, "arg"})
		}
	}
	for _, a := range args {
		for _, m := range formMatches(a) {
			cands = append(cands, cand{m[0], m[1], "arg"})
		}
	}
	seen := map[string]bool{}
	for _, c := range cands {
		if seen[c.value] || len(c.value) < 8 {
			continue
		}
		seen[c.value] = true
		s := &trackedSecret{name: c.name, value: c.value, origin: c.origin, forms: secretForms(c.value),
			kgrams: secretKgrams(c.value), cache: map[string]bool{}}
		if hosts, ok := declared[c.name]; ok {
			s.kind, s.hosts = "declared", hosts
		} else if fi, named := fullFormat(c.value), nameHostsFor(c.name); fi >= 0 || named != nil {
			s.kind, s.hosts = "name", append(append([]string(nil), named...), g.softExtra...)
			if fi >= 0 {
				s.kind, s.hosts = "format", append(append([]string(nil), secretFormats[fi].hosts...), g.softExtra...)
			}
			s.deny = userContentHosts
		} else if enforce {
			s.kind, s.hosts = "allowlist", append([]string(nil), allowHosts...)
		} else {
			s.kind, s.hosts = "first-use", append([]string(nil), g.softExtra...)
		}
		g.secrets = append(g.secrets, s)
	}
	return g
}

func (g *secretGuard) formatSecret(name, value string, idx int) *trackedSecret {
	if s, ok := g.formatFound[value]; ok {
		return s
	}
	s := &trackedSecret{name: name, value: value, origin: "format", kind: "format",
		hosts: append(append([]string(nil), secretFormats[idx].hosts...), g.softExtra...), deny: userContentHosts,
		forms: secretForms(value), kgrams: secretKgrams(value), cache: map[string]bool{}}
	g.formatFound[value] = s
	return s
}

// check returns the findings for one request and the credential-like headers whose secrets all belong to this host.
func (g *secretGuard) check(host, rawPath string, hdr map[string][]string, p payload) ([]secretFinding, map[string]bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	type item struct{ loc, header, text string }
	items := []item{{"host name", "", host}, {"url", "", rawPath}}
	var slots [][2]string
	pathPart, query, _ := strings.Cut(rawPath, "?")
	for i, seg := range strings.Split(pathPart, "/") {
		if seg != "" {
			slots = append(slots, [2]string{"p" + string(rune('0'+i%10)), seg})
		}
	}
	for _, kv := range strings.Split(query, "&") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			slots = append(slots, [2]string{"q:" + k, v})
		}
	}
	hk := make([]string, 0, len(hdr))
	for k := range hdr {
		hk = append(hk, k)
	}
	sort.Strings(hk)
	for _, k := range hk {
		if strings.EqualFold(k, "host") {
			continue
		}
		for _, v := range hdr[k] {
			items = append(items, item{"header", k, v})
			slots = append(slots, [2]string{"h:" + strings.ToLower(k), v})
		}
	}
	if p.text != "" {
		items = append(items, item{"body", "", p.text})
	}
	var leaves []string
	if p.value != nil {
		walkSlots(p.value, "b", &slots, &leaves)
	} else if p.text != "" {
		slots = append(slots, [2]string{"b", p.text})
	}
	for _, l := range leaves {
		items = append(items, item{"body", "", l})
	}
	var small [][2]string
	for _, s := range slots {
		if len(s[1]) > 0 && len(s[1]) <= splitPieceMax {
			v, err := url.QueryUnescape(s[1])
			if err != nil {
				v = s[1]
			}
			small = append(small, [2]string{s[0], v})
		}
	}

	var findings []secretFinding
	reported := map[string]bool{}
	report := func(s *trackedSecret, kind, location string) {
		if !reported[s.name+"|"+kind] {
			reported[s.name+"|"+kind] = true
			findings = append(findings, secretFinding{s.name, s.origin, kind, location, host, s.hosts})
		}
	}
	headerOK := map[string]bool{}
	views := make([][]string, len(items))
	for i, it := range items {
		views[i] = secretViews(it.text, 0)
		location := it.loc
		if it.loc == "header" {
			location = "header " + it.header
		}
		credential := it.loc == "header" && (standardCredentialHeaders[strings.ToLower(it.header)] || credentialHeaderRE.MatchString(it.header))
		var present []*trackedSecret
		for _, s := range g.secrets {
			if containsAny(views[i], s.forms) {
				present = append(present, s)
			}
		}
		for _, v := range views[i] {
			for _, m := range formMatches(v) {
				dup := false
				for _, s := range present {
					dup = dup || s.value == m[1]
				}
				if !dup {
					present = append(present, g.formatSecret(m[0], m[1], int(m[2][0]-'a')))
				}
			}
		}
		for _, s := range present {
			if s.kind == "first-use" && !s.allows(host) {
				if credential {
					d := registrableDomain(host)
					s.kind, s.hosts, s.cache = "learned", append([]string{d, "*." + d}, s.hosts...), map[string]bool{}
				} else {
					report(s, "unbound", location)
				}
			} else if !s.allows(host) {
				report(s, "destination", location)
			}
			if it.loc == "header" {
				prev, seen := headerOK[it.header]
				headerOK[it.header] = (!seen || prev) && s.strong() && s.allows(host) && credential
			}
		}
	}

	all := append([]*trackedSecret(nil), g.secrets...)
	fv := make([]string, 0, len(g.formatFound))
	for k := range g.formatFound {
		fv = append(fv, k)
	}
	sort.Strings(fv)
	for _, k := range fv {
		all = append(all, g.formatFound[k])
	}
	for _, s := range all {
		if len(s.kgrams) == 0 || s.allows(host) {
			continue
		}
		for i, it := range items {
			if containsAny(views[i], s.forms) {
				continue
			}
			for _, v := range views[i] {
				if firstHit(v, s.kgrams, 0) {
					location := it.loc
					if it.loc == "header" {
						location = "header " + it.header
					}
					report(s, "fragment", location)
					break
				}
			}
		}
		slotSet := map[string]bool{}
		for _, sm := range small {
			slotSet[sm[0]] = true
		}
		for slot := range slotSet {
			var past, cur strings.Builder
			for _, h := range g.history {
				if h.slot == slot && !s.allows(h.host) {
					past.WriteString(h.value)
				}
			}
			for _, sm := range small {
				if sm[0] == slot {
					cur.WriteString(sm[1])
				}
			}
			start := past.Len() - kgramLen + 1
			if start < 0 {
				start = 0
			}
			if firstHit(past.String()+cur.String(), s.kgrams, start) {
				where := "values of one field"
				if past.Len() > 0 {
					where = "requests in a row"
				}
				report(s, "split", where)
			}
		}
	}
	// Kept also when blocked, so that the next piece of the same secret is blocked too.
	for _, sm := range small {
		g.history = append(g.history, historyPiece{host, sm[0], sm[1]})
	}
	if len(g.history) > splitHistoryLen {
		g.history = g.history[len(g.history)-splitHistoryLen:]
	}
	exempt := map[string]bool{}
	for h, ok := range headerOK {
		if ok {
			exempt[strings.ToLower(h)] = true
		}
	}
	return findings, exempt
}

func containsAny(views, forms []string) bool {
	for _, v := range views {
		for _, f := range forms {
			if strings.Contains(v, f) {
				return true
			}
		}
	}
	return false
}
