package certauth

import (
	"strings"
	"testing"
)

// TestCededSealSpellingsOfOneOrganization registers a company with a ceded seal and then
// authenticates it with seals that write its identifier in every other accepted spelling (case,
// repeated country prefix, spacing) or name another representative, and with a seal in its own name. All of them must resolve to the
// same canonical identifier, and so to the same registration, DID, TMF organization, powers and
// tokens: different spellings of one organization must never split it (ISBECORE-421).
func TestCededSealSpellingsOfOneOrganization(t *testing.T) {
	env := newE2EEnv(t)
	ca := newSimulatedCA(t)
	o := organization{"VATES-B90000006", "EJEMPLO SL", "admin@ejemplo.example", "ES"}

	header, seal := ca.cededSeal(t, sealCN("vates-esb90000006"))
	p, cookie := env.register(t, header, o)
	id, at := env.tokens(t, p)
	checkCededSealTokens(t, o, seal, id, at)

	for _, cn := range []string{
		sealCN("VATES-B90000006"),
		"12345678Z JUAN GARCIA LOPEZ (R: VATES-B90000006)", // another representative
		"  X1234567L  MARIA PEÑA  (r:vates-b90000006) ",
		sealCN("VATES-ESB90000006"),
	} {
		header, seal := ca.cededSeal(t, cn)
		id, at := env.tokens(t, env.login(t, header, o.id))
		checkCededSealTokens(t, o, seal, id, at)
	}

	// The SSO session of the registration
	id, at = env.tokens(t, env.loginWithSSO(t, cookie))
	checkClaims(t, "SSO ID token", id, map[string]any{"sub": o.id, "organization_identifier": o.id, "power": managementPowers(o.id)})
	checkClaims(t, "SSO access token", at, map[string]any{"vc.credentialSubject.mandate.mandator.id": "did:elsi:" + o.id})

	// An ordinary seal of the company in its own name (organizationIdentifier VATES-B90000006) is
	// the same organization: no new registration
	header, _ = ca.ownSeal(t, o.name, o.id, "B90000006")
	id, _ = env.tokens(t, env.login(t, header, o.id))
	checkClaims(t, "ID token of the own seal", id, map[string]any{"sub": o.id, "organization_identifier": o.id, "power": managementPowers(o.id)})

	// A single registration, under the canonical identifier
	var count int
	if err := env.raw.QueryRow(`SELECT count(*) FROM registrations WHERE upper(organization_identifier) LIKE '%B90000006%'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("%d registrations of the company (%v), want 1", count, err)
	}
	if err := env.raw.QueryRow(`SELECT count(*) FROM registrations WHERE organization_identifier = ?`, o.id).Scan(&count); err != nil || count != 1 {
		t.Fatalf("registration not under %s: %d %v", o.id, count, err)
	}

	// TMF and Management only ever received the canonical identifier and the DID derived from it
	tmf := env.tmf.all()
	if !strings.Contains(tmf, "did:elsi:"+o.id) {
		t.Fatalf("TMF did not receive did:elsi:%s:\n%s", o.id, tmf)
	}
	for name, all := range map[string]string{"TMF": tmf, "Management": env.management.all()} {
		if !strings.Contains(all, o.id) {
			t.Fatalf("%s did not receive %s:\n%s", name, o.id, all)
		}
		for _, other := range []string{"ESB90000006", "b90000006", "vates"} {
			if strings.Contains(all, other) {
				t.Fatalf("%s received a non-canonical spelling %q:\n%s", name, other, all)
			}
		}
	}
}
