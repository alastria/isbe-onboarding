package mainserver

import (
	"slices"
	"testing"
)

func TestCertSecAdmins(t *testing.T) {
	for env, want := range map[string][]string{
		"":          nil,
		"  ":        nil,
		"aa":        {"aa"},
		"aa, bb,":   {"aa", " bb", ""}, // CertSec trims, validates and skips the empty entries
		"aa:bb,cc ": {"aa:bb", "cc"},
	} {
		if got := certSecAdmins(envOf(map[string]string{"CERTSEC_ADMIN_CERT_SHA256": env})); !slices.Equal(got, want) {
			t.Errorf("%q: got %q, want %q", env, got, want)
		}
	}
}
