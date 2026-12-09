package certauth

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	certsec "github.com/alastria/isbe-onboarding/certsecserver"
	"github.com/alastria/isbe-onboarding/internal/cededseal"
	"github.com/alastria/isbe-onboarding/internal/models"
	"github.com/alastria/isbe-onboarding/internal/tmfservice"
	"github.com/alastria/isbe-onboarding/tsaservice"
	"github.com/alastria/isbe-onboarding/tsaservice/tsatest"
	"github.com/alastria/isbe-onboarding/types"
	"github.com/gofiber/fiber/v2"
)

// recorder keeps the requests received by a fake external service
type recorder struct {
	mu   sync.Mutex
	reqs []string // method, path and body
}

func (r *recorder) server(t *testing.T, status int, body string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.reqs = append(r.reqs, req.Method+" "+req.URL.Path+" "+string(b))
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.reqs, "\n")
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

// e2eEnv runs CertSec and CertAuth as in the real server (CertSec listening on a local port and
// sharing the authentication processes with CertAuth), in production, with local fakes of EU DSS,
// the TSA, TMF, Management and WeasyPrint. Alastria is already registered.
type e2eEnv struct {
	*testEnv
	port             string
	dssCalls         func() int32
	tmf, management  *recorder
	certSecIsRunning bool
}

func newE2EEnv(t *testing.T, beneficiary string) *e2eEnv {
	t.Helper()
	// WeasyPrint: a fake that returns a PDF
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "weasyprint"), []byte("#!/bin/sh\ncat >/dev/null\nprintf '%%PDF-1.4 fake contract'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	dssURL, dssCalls := fakeDSS(t, "PASSED")
	e := newTestEnv(t, types.PROFILE_ISBE_PRO, dssURL)
	s := e.s
	s.certAuthURL = "https://certauth.test"

	tsa := tsatest.New(t).NewServer(t)
	inter := filepath.Join(t.TempDir(), "inter.pem")
	if err := os.WriteFile(inter, []byte(tsa.Authority.IntermediatePEM()), 0o600); err != nil {
		t.Fatal(err)
	}
	tsaService, err := tsaservice.NewTSAService(&tsaservice.TSAConfig{
		TSAURL: tsa.URL + "/tsa", TSAUser: tsatest.User, TSAPassword: tsatest.Password,
		TrustAnchorsPEM: tsa.Authority.RootPEM(), IntermediatesFile: inter, AllowInsecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.tsaService = tsaService

	env := &e2eEnv{testEnv: e, dssCalls: dssCalls.Load, tmf: &recorder{}, management: &recorder{}}
	s.tmfService, err = tmfservice.NewTMFService(&tmfservice.TMFClientConfig{BaseURL: env.tmf.server(t, http.StatusCreated, `{}`).URL})
	if err != nil {
		t.Fatal(err)
	}
	s.managementURL = env.management.server(t, http.StatusOK, `{"organization_identifier":"`+beneficiary+`","powers":"basic"}`).URL
	s.managementAPIKey = "test-key"

	if _, err := e.raw.Exec(`INSERT INTO registrations (organization_identifier, organization, email, country) VALUES (?, 'ALASTRIA', 'alastria@example.com', 'ES')`, sealHolder); err != nil {
		t.Fatal(err)
	}

	// Contracts are written under data/contracts in the working directory
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("data/contracts", 0o755); err != nil {
		t.Fatal(err)
	}

	env.port = freePort(t)
	cs, err := certsec.New(s.db, s.authprocCache, s.ssoCache, &certsec.Config{
		Profile:                 types.PROFILE_ISBE_PRO,
		CertAuthURL:             s.certAuthURL,
		CertificateBackEndpoint: CertificateBackEndpoint,
		CertSecPort:             env.port,
		CededSeal:               &cededseal.Config{HolderOrganizationIdentifier: sealHolder},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = cs.Start(ctx) }()
	return env
}

// present starts an authentication of the relying party, presents the certificate to CertSec in
// the header set by the reverse proxy and runs the step where CertAuth validates it. It returns the
// process and the page shown to the user.
func (env *e2eEnv) present(t *testing.T, header string) (*models.AuthProcess, string) {
	t.Helper()
	p := &models.AuthProcess{Code: "e2e-" + time.Now().Format("150405.000000000"), ClientID: testClientID, RedirectURI: testRedirectURL, Scopes: []string{"openid", "eidas"}, State: "st"}
	env.s.authprocCache.Set(p.Code, p, time.Minute)

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", "http://127.0.0.1:"+env.port+"/auth?code="+p.Code, nil)
	req.Header.Set("tls-client-certificate", header)
	var resp *http.Response
	var err error
	for i := 0; ; i++ {
		if resp, err = client.Do(req); err == nil || i == 100 {
			break
		}
		time.Sleep(20 * time.Millisecond) // CertSec starting
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || !strings.Contains(resp.Header.Get("Location"), CertificateBackEndpoint) {
		t.Fatalf("CertSec: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, body := env.do(t, httptest.NewRequest("GET", CertificateBackEndpoint+"?code="+p.Code, nil))
	return p, body
}

// TestCededSealEndToEnd registers a foreign company with a simulated seal of Alastria ceded to it,
// with the profile of the DigitelTS sample, from the certificate received by CertSec to the tokens
// of the relying party.
func TestCededSealEndToEnd(t *testing.T) {
	env := newE2EEnv(t, sealBeneficiary)
	s := env.s
	header, seal := newSimulatedCA(t).cededSeal(t, sealBeneficiary+" onboarding ISBE")

	// 1-3. CertSec receives the seal; CertAuth validates it with EU DSS and asks for the email.
	// The registration of Alastria is not used.
	p, body := env.present(t, header)
	accepted, attempt := p.AcceptedCertificate()
	if accepted == nil || !accepted.CededSeal || !accepted.EIDASCertificate || accepted.OrganizationID != sealBeneficiary || env.dssCalls() != 1 {
		t.Fatalf("certificate not accepted as a ceded eIDAS seal of %s: %+v", sealBeneficiary, accepted)
	}
	if !accepted.Certificate.Equal(seal) {
		t.Fatalf("CertSec did not hand over the seal (the first certificate of the chain)")
	}
	if p.Completed() != nil || strings.Contains(body, "alastria@example.com") {
		t.Fatalf("the seal used the registration of Alastria")
	}

	// 4. The email is verified (the code would arrive by email)
	p.SetEmailVerification(attempt, "jean@acme.example", "123456")
	_, body = env.do(t, postForm(verifyEmailCodeEndpoint, url.Values{"auth_code": {p.Code}, "email": {"jean@acme.example"}, "verification_code": {"123456"}}))
	if !strings.Contains(body, `name="organization_name"`) || !strings.Contains(body, sealBeneficiary) {
		t.Fatalf("contract form without the organization name to enter or the identifier of the seal")
	}

	// 5. The user fills the form, reviews the contract and accepts it
	form := url.Values{
		"auth_code": {p.Code}, "organization_name": {"ACME SARL"}, "organization_country": {"ES"},
		"organization_address": {"1 rue de Rivoli, Paris"}, "organization_nif": {sealHolder},
		"representative_title": {"D."}, "representative_name": {"Jean Dupont"}, "representative_email": {"jean@acme.example"},
		"contract_base": {"on"}, "contract_basic": {"on"},
	}
	resp, body := env.do(t, postForm(presentContractForAcceptanceEndpoint, form))
	if resp.StatusCode != fiber.StatusOK || !strings.Contains(body, "ACME SARL") || strings.Contains(body, sealHolder) {
		t.Fatalf("contract to review: status %d", resp.StatusCode)
	}
	resp, body = env.do(t, postForm(contractAcceptedEndpoint, form))
	if resp.StatusCode != fiber.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), testRedirectURL) {
		t.Fatalf("contract accepted: status %d, location %q: %.500s", resp.StatusCode, resp.Header.Get("Location"), body)
	}

	// The company is registered with the identifier and country of the seal and the name entered
	var org, country, email string
	if err := env.raw.QueryRow(`SELECT organization, country, email FROM registrations WHERE organization_identifier = ?`, sealBeneficiary).Scan(&org, &country, &email); err != nil {
		t.Fatalf("registration of %s: %v", sealBeneficiary, err)
	}
	if org != "ACME SARL" || country != "FR" || email != "jean@acme.example" {
		t.Fatalf("registration: %q %q %q", org, country, email)
	}
	if err := env.raw.QueryRow(`SELECT email FROM registrations WHERE organization_identifier = ?`, sealHolder).Scan(&email); err != nil || email != "alastria@example.com" {
		t.Fatalf("registration of Alastria changed: %q %v", email, err)
	}
	if ev, err := s.db.GetRegistrationEvidence(sealBeneficiary); err != nil || len(ev.Timestamp) == 0 {
		t.Fatalf("registration without timestamped evidence: %v", err)
	}

	// TMF and Management received the company, never Alastria
	for name, r := range map[string]*recorder{"TMF": env.tmf, "Management": env.management} {
		if all := r.all(); !strings.Contains(all, sealBeneficiary) || strings.Contains(all, sealHolder) {
			t.Fatalf("%s requests:\n%s", name, all)
		}
	}

	// 6. The relying party gets tokens for the company
	status, claims := env.exchange(t, p)
	if status != fiber.StatusOK || !strings.Contains(claims, `"organization_identifier":"`+sealBeneficiary+`"`) ||
		!strings.Contains(claims, "did:elsi:"+sealBeneficiary) || strings.Contains(claims, `"organization_identifier":"`+sealHolder+`"`) {
		t.Fatalf("tokens: status %d, claims %s", status, claims)
	}
}

// TestSimulatedSealCommonNames presents simulated seals of Alastria with different commonNames:
// only those naming another organization with its country are accepted, for that organization.
func TestSimulatedSealCommonNames(t *testing.T) {
	env := newE2EEnv(t, sealBeneficiary)
	ca := newSimulatedCA(t)
	cases := []struct {
		cn   string
		want string // organization accepted; empty: rejected as not authorized
	}{
		{"VATFR-12345678901 onboarding ISBE", "VATFR-12345678901"},
		{"VATFR-12345678901", "VATFR-12345678901"},
		{"NTRDE-HRB123456 onboarding ISBE", "NTRDE-HRB123456"},
		{"NL:KVK-12345678 onboarding ISBE", "NL:KVK-12345678"},
		{"TEST S.L.", ""},                         // the name, as in the DigitelTS sample
		{"ASOCIACION CONSORCIO RED ALASTRIA", ""}, // an own seal of Alastria
		{sealHolder + " onboarding ISBE", ""},     // ceded to Alastria
		{"12345678901 onboarding ISBE", ""},       // no country
		{"FR12345678901 onboarding ISBE", ""},     // EU VAT number without the ETSI prefix (open question)
	}
	for _, tc := range cases {
		t.Run(tc.cn, func(t *testing.T) {
			header, _ := ca.cededSeal(t, tc.cn)
			p, body := env.present(t, header)
			accepted, _ := p.AcceptedCertificate()
			if tc.want == "" {
				if accepted != nil || !strings.Contains(body, "Certificado no autorizado") {
					t.Fatalf("not rejected as not authorized: %+v", accepted)
				}
				return
			}
			if accepted == nil || !accepted.CededSeal || accepted.OrganizationID != tc.want {
				t.Fatalf("got %+v, want ceded seal of %s", accepted, tc.want)
			}
		})
	}
}
