package main

import (
	"encoding/base32"
	"strings"
	"testing"
)

// Parity with sentinel/secretbind.py: rot13 of every secret form and of its k-grams, and base32 runs read in each of the 8 block starts.
func TestRot13AndBase32ViewsMatchPython(t *testing.T) {
	secret := "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
	if rot13(rot13(secret)) != secret || rot13("ghp_aB3") != "tuc_nO3" {
		t.Fatalf("rot13 wrong: %q", rot13("ghp_aB3"))
	}
	if !containsAny([]string{"x=" + rot13(secret)}, secretForms(secret)) {
		t.Error("rot13 of the secret is not among its forms")
	}
	if !containsAny([]string{"x=" + rot13(secret[:20])}, []string{rot13(secret)[:20]}) {
		t.Error("containsAny sanity check failed")
	}
	grams := secretKgrams(secret)
	if !firstHit("payload "+rot13(secret), grams, 0) {
		t.Error("rot13 k-gram not found")
	}
	enc := base32.StdEncoding.EncodeToString([]byte("prefix " + secret))
	for _, variant := range []string{enc, strings.ToLower(enc), strings.TrimRight(enc, "=")} {
		if !containsAny(secretViews("data="+variant, 0), []string{secret[:30]}) { // the tail after the last full 8-letter block is not decoded, as in Python
			t.Errorf("base32 form not decoded: %s", variant)
		}
	}
	// A run that starts off the block boundary is still read.
	shifted := base32.StdEncoding.EncodeToString([]byte("abc" + secret))
	if !containsAny(secretViews("zz"+shifted[3:], 0), []string{secret[10:30]}) {
		t.Error("off-boundary base32 not read")
	}
}
