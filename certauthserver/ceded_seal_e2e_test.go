package certauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"io"
	"math/big"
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

// newCededSealCertificate returns, as base64 DER, a seal with the profile of the DigitelTS sample
// (QCP-l, digitalSignature and nonRepudiation, clientAuth and emailProtection), issued to Alastria
// and ceded to sealBeneficiary.
func newCededSealCertificate(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:         sealBeneficiary + " onboarding ISBE",
			Organization:       []string{"ASOCIACION CONSORCIO RED ALASTRIA"},
			OrganizationalUnit: []string{"ISBE"},
			Country:            []string{"ES"},
			SerialNumber:       "G87936159",
			ExtraNames:         []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 97}, Value: sealHolder}},
		},
		NotBefore:         time.Now().Add(-time.Hour),
		NotAfter:          time.Now().Add(24 * time.Hour),
		KeyUsage:          x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		ExtKeyUsage:       []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection},
		PolicyIdentifiers: []asn1.ObjectIdentifier{{0, 4, 0, 194112, 1, 1}}, // QCP-l
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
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

// TestCededSealEndToEnd registers a foreign company with a seal of Alastria ceded to it, from the
// certificate received by CertSec to the tokens of the relying party. Everything runs locally:
// EU DSS, the TSA, TMF, Management and WeasyPrint are fakes. Alastria is already registered, to
// check that the company does not take its registration.
func TestCededSealEndToEnd(t *testing.T) {
	// WeasyPrint: a fake that returns a PDF
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "weasyprint"), []byte("#!/bin/sh\ncat >/dev/null\nprintf '%%PDF-1.4 fake contract'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	// CertAuth in production, with the fakes of the external services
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

	var tmf, management recorder
	s.tmfService, err = tmfservice.NewTMFService(&tmfservice.TMFClientConfig{BaseURL: tmf.server(t, http.StatusCreated, `{}`).URL})
	if err != nil {
		t.Fatal(err)
	}
	s.managementURL = management.server(t, http.StatusOK, `{"organization_identifier":"`+sealBeneficiary+`","powers":"basic"}`).URL
	s.managementAPIKey = "test-key"

	if _, err := e.raw.Exec(`INSERT INTO registrations (organization_identifier, organization, email, country) VALUES (?, 'ALASTRIA', 'alastria@example.com', 'ES')`, sealHolder); err != nil {
		t.Fatal(err)
	}

	// Contracts are written under data/contracts in the working directory
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("data/contracts", 0o755); err != nil {
		t.Fatal(err)
	}

	// CertSec, sharing the authentication processes with CertAuth as in the real server
	port := freePort(t)
	cs, err := certsec.New(s.db, s.authprocCache, s.ssoCache, &certsec.Config{
		Profile:                 types.PROFILE_ISBE_PRO,
		CertAuthURL:             s.certAuthURL,
		CertificateBackEndpoint: CertificateBackEndpoint,
		CertSecPort:             port,
		CededSeal:               &cededseal.Config{HolderOrganizationIdentifier: sealHolder},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = cs.Start(ctx) }()

	// 1. The relying party starts an authentication
	p := &models.AuthProcess{Code: "e2e-code", ClientID: testClientID, RedirectURI: testRedirectURL, Scopes: []string{"openid", "eidas"}, State: "st"}
	s.authprocCache.Set(p.Code, p, time.Minute)

	// 2. The browser presents the seal to CertSec (the reverse proxy sets the header)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", "http://127.0.0.1:"+port+"/auth?code="+p.Code, nil)
	req.Header.Set("tls-client-certificate", newCededSealCertificate(t))
	var resp *http.Response
	for i := 0; ; i++ {
		if resp, err = client.Do(req); err == nil || i == 50 {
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

	// 3. CertAuth validates the seal with EU DSS and asks for the email: Alastria's registration is not used
	_, body := e.do(t, httptest.NewRequest("GET", CertificateBackEndpoint+"?code="+p.Code, nil))
	accepted, attempt := p.AcceptedCertificate()
	if accepted == nil || !accepted.CededSeal || !accepted.EIDASCertificate || accepted.OrganizationID != sealBeneficiary || dssCalls.Load() != 1 {
		t.Fatalf("certificate not accepted as a ceded eIDAS seal of %s: %+v", sealBeneficiary, accepted)
	}
	if p.Completed() != nil || strings.Contains(body, "alastria@example.com") {
		t.Fatalf("the seal used the registration of Alastria")
	}

	// 4. The email is verified (the code would arrive by email)
	p.SetEmailVerification(attempt, "jean@acme.example", "123456")
	_, body = e.do(t, postForm(verifyEmailCodeEndpoint, url.Values{"auth_code": {p.Code}, "email": {"jean@acme.example"}, "verification_code": {"123456"}}))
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
	resp, body = e.do(t, postForm(presentContractForAcceptanceEndpoint, form))
	if resp.StatusCode != fiber.StatusOK || !strings.Contains(body, "ACME SARL") || strings.Contains(body, sealHolder) {
		t.Fatalf("contract to review: status %d", resp.StatusCode)
	}
	resp, body = e.do(t, postForm(contractAcceptedEndpoint, form))
	if resp.StatusCode != fiber.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), testRedirectURL) {
		t.Fatalf("contract accepted: status %d, location %q: %.500s", resp.StatusCode, resp.Header.Get("Location"), body)
	}

	// The company is registered with the identifier and country of the seal and the name entered
	var org, country, email string
	if err := e.raw.QueryRow(`SELECT organization, country, email FROM registrations WHERE organization_identifier = ?`, sealBeneficiary).Scan(&org, &country, &email); err != nil {
		t.Fatalf("registration of %s: %v", sealBeneficiary, err)
	}
	if org != "ACME SARL" || country != "FR" || email != "jean@acme.example" {
		t.Fatalf("registration: %q %q %q", org, country, email)
	}
	if err := e.raw.QueryRow(`SELECT email FROM registrations WHERE organization_identifier = ?`, sealHolder).Scan(&email); err != nil || email != "alastria@example.com" {
		t.Fatalf("registration of Alastria changed: %q %v", email, err)
	}
	if ev, err := s.db.GetRegistrationEvidence(sealBeneficiary); err != nil || len(ev.Timestamp) == 0 {
		t.Fatalf("registration without timestamped evidence: %v", err)
	}

	// TMF and Management received the company, never Alastria
	for name, r := range map[string]*recorder{"TMF": &tmf, "Management": &management} {
		if all := r.all(); !strings.Contains(all, sealBeneficiary) || strings.Contains(all, sealHolder) {
			t.Fatalf("%s requests:\n%s", name, all)
		}
	}

	// 6. The relying party gets tokens for the company
	status, claims := e.exchange(t, p)
	if status != fiber.StatusOK || !strings.Contains(claims, `"organization_identifier":"`+sealBeneficiary+`"`) ||
		!strings.Contains(claims, "did:elsi:"+sealBeneficiary) || strings.Contains(claims, `"organization_identifier":"`+sealHolder+`"`) {
		t.Fatalf("tokens: status %d, claims %s", status, claims)
	}
}
