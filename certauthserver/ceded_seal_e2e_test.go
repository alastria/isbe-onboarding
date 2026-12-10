package certauth

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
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

// managementPowers are the powers that the fake of Management gives to an organization: they name
// it, so that a token with the powers of another organization is detected.
func managementPowers(organizationIdentifier string) string {
	return `[{"domain":"ISBE","function":"Onboarding","owner":"` + organizationIdentifier + `"}]`
}

// fakeManagement answers as Management for the organization of each request: the registration
// (POST with the organization_identifier field) and the lookup (GET /organization/{id}).
func fakeManagement(t *testing.T, r *recorder) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		org := strings.TrimPrefix(req.URL.Path, "/organization/")
		if req.Method == http.MethodPost {
			org = req.FormValue("organization_identifier")
		}
		r.mu.Lock()
		r.reqs = append(r.reqs, req.Method+" "+req.URL.Path+" "+org)
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		var body any
		switch req.Method {
		case http.MethodPost:
			body = map[string]any{"organization_identifier": org, "powers": managementPowers(org)}
		case http.MethodGet:
			var policies []any
			_ = json.Unmarshal([]byte(managementPowers(org)), &policies)
			body = map[string]any{"organization_identifier": org, "role": map[string]any{"policies": policies}}
		default:
			body = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newE2EEnv(t *testing.T) *e2eEnv {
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
	s.managementURL = fakeManagement(t, env.management).URL
	s.managementAPIKey = "test-key"

	if _, err := e.raw.Exec(`INSERT INTO registrations (organization_identifier, organization, email, country, contract_form, eidas_cert, contract_document) VALUES (?, 'ALASTRIA', 'alastria@example.com', 'ES', jsonb('{"organization_name":"ALASTRIA"}'), '', 'alastria.pdf')`, sealHolder); err != nil {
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

// organization is a company that registers in the end-to-end tests
type organization struct {
	id, name, email, country string
}

// register runs the onboarding of a new organization with the certificate: email, contract form,
// contract review and acceptance. It returns the process and the SSO cookie set at the end.
func (env *e2eEnv) register(t *testing.T, header string, o organization) (*models.AuthProcess, *http.Cookie) {
	t.Helper()
	p, body := env.present(t, header)
	accepted, attempt := p.AcceptedCertificate()
	if accepted == nil || accepted.OrganizationID != o.id || p.Completed() != nil || strings.Contains(body, "alastria@example.com") {
		t.Fatalf("certificate of %s not accepted for a new registration: %+v", o.id, accepted)
	}

	p.SetEmailVerification(attempt, o.email, "123456")
	_, body = env.do(t, postForm(verifyEmailCodeEndpoint, url.Values{"auth_code": {p.Code}, "email": {o.email}, "verification_code": {"123456"}}))
	if !strings.Contains(body, o.id) {
		t.Fatalf("contract form without the identifier %s", o.id)
	}
	if accepted.CededSeal {
		// Nothing of the holder is prefilled for the company: name, NIF, address (the contract
		// names Alastria, with its NIF, only as the other party)
		if !strings.Contains(body, `name="organization_name"`) {
			t.Fatalf("contract form without the organization name to enter")
		}
		for _, holderData := range []string{"ASOCIACION CONSORCIO RED ALASTRIA", sealHolder, `value="G87936159"`, "Calle de Alastria"} {
			if strings.Contains(body, holderData) {
				t.Fatalf("contract form of %s with data of the holder: %s", o.id, holderData)
			}
		}
	}

	// The country and the identifier of the form are ignored: they come from the certificate
	form := url.Values{
		"auth_code": {p.Code}, "organization_name": {o.name}, "organization_country": {"ES"},
		"organization_address": {"1 Main Street"}, "organization_nif": {sealHolder},
		"representative_title": {"D."}, "representative_name": {"Legal Representative"}, "representative_email": {o.email},
		"contract_base": {"on"}, "contract_basic": {"on"},
	}
	resp, body := env.do(t, postForm(presentContractForAcceptanceEndpoint, form))
	if resp.StatusCode != fiber.StatusOK || !strings.Contains(body, o.name) || !strings.Contains(body, o.id) || strings.Contains(body, sealHolder) {
		t.Fatalf("contract to review of %s: status %d", o.id, resp.StatusCode)
	}
	resp, body = env.do(t, postForm(contractAcceptedEndpoint, form))
	if resp.StatusCode != fiber.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), testRedirectURL) {
		t.Fatalf("contract accepted: status %d, location %q: %.500s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "__Http-sso_certauth" {
			return p, c
		}
	}
	t.Fatalf("no SSO cookie after the registration of %s", o.id)
	return nil, nil
}

// login authenticates again an organization that is already registered: no email nor contract
func (env *e2eEnv) login(t *testing.T, header, organizationIdentifier string) *models.AuthProcess {
	t.Helper()
	p, _ := env.present(t, header)
	done := p.Completed()
	if done == nil || done.Certificate == nil || done.Certificate.OrganizationID != organizationIdentifier {
		t.Fatalf("registered organization %s not authenticated directly: %+v", organizationIdentifier, done)
	}
	return p
}

// loginWithSSO starts an authorization with the SSO cookie and returns the process it completes
func (env *e2eEnv) loginWithSSO(t *testing.T, cookie *http.Cookie) *models.AuthProcess {
	t.Helper()
	q := url.Values{"response_type": {"code"}, "client_id": {testClientID}, "redirect_uri": {testRedirectURL}, "scope": {"openid eidas"}, "state": {"s"}}
	req := httptest.NewRequest("GET", authorization_endpoint+"?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	resp, _ := env.do(t, req)
	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(location.String(), testRedirectURL) {
		t.Fatalf("SSO session not reused: %q", resp.Header.Get("Location"))
	}
	p, found := env.s.authprocCache.Get(location.Query().Get("code"))
	if !found {
		t.Fatalf("no authentication process for the SSO redirection")
	}
	return p
}

// tokens exchanges the code of the process and returns the decoded claims of its ID and access tokens
func (env *e2eEnv) tokens(t *testing.T, p *models.AuthProcess) (id, at map[string]any) {
	t.Helper()
	resp, body := env.do(t, postForm(token_endpoint, url.Values{"grant_type": {"authorization_code"}, "code": {p.Code}, "client_id": {testClientID}}))
	var tokens map[string]any
	if resp.StatusCode != fiber.StatusOK || json.Unmarshal([]byte(body), &tokens) != nil {
		t.Fatalf("token endpoint: status %d: %s", resp.StatusCode, body)
	}
	decode := func(name string) map[string]any {
		parts := strings.Split(fmt.Sprint(tokens[name]), ".")
		if len(parts) != 3 {
			t.Fatalf("%s is not a JWT", name)
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		if err != nil || json.Unmarshal(payload, &claims) != nil {
			t.Fatalf("%s: undecodable claims", name)
		}
		return claims
	}
	return decode("id_token"), decode("access_token")
}

// claim returns the value at a dotted path of the claims, or nil
func claim(claims map[string]any, path string) any {
	var v any = claims
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// checkClaims checks the claims at each path (nil: absent)
func checkClaims(t *testing.T, token string, claims map[string]any, want map[string]any) {
	t.Helper()
	for path, w := range want {
		if got := claim(claims, path); fmt.Sprint(got) != fmt.Sprint(w) {
			t.Errorf("%s %s = %v, want %v", token, path, got, w)
		}
	}
}

// checkCededSealTokens checks that the tokens of a ceded seal identify the beneficiary everywhere,
// and that the holder appears only as such in certificate_holder (and in the certificate itself).
func checkCededSealTokens(t *testing.T, o organization, seal *x509.Certificate, id, at map[string]any) {
	t.Helper()
	checkClaims(t, "ID token", id, map[string]any{
		"sub": o.id, "organization_identifier": o.id, "user_identifier": o.id, "serial_number": o.id,
		"organization": o.name, "name": o.name, "country": o.country, "email": o.email,
		"power":      managementPowers(o.id),
		"given_name": nil, "family_name": nil, "organizational_unit": nil, "street_address": nil, "locality": nil, "postal_code": nil,
		"ceded_seal": true,
		"certificate_holder.organization_identifier": sealHolder,
		"certificate_holder.serial_number":           "G87936159",
		"certificate_holder.organization":            "ASOCIACION CONSORCIO RED ALASTRIA",
	})
	mandate := "vc.credentialSubject.mandate."
	checkClaims(t, "access token", at, map[string]any{
		mandate + "mandatee.id": o.id, mandate + "mandatee.employeeId": o.id, mandate + "mandatee.firstName": "", mandate + "mandatee.lastName": "",
		mandate + "mandator.id": "did:elsi:" + o.id, mandate + "mandator.organizationIdentifier": o.id, mandate + "mandator.serialNumber": o.id,
		mandate + "mandator.organization": o.name, mandate + "mandator.country": o.country,
		"ceded_seal": true, "certificate_holder.organization_identifier": sealHolder, "certificate_holder.serial_number": "G87936159",
	})

	// No other claim carries data of the holder
	for name, claims := range map[string]map[string]any{"ID token": id, "access token": at} {
		c := maps.Clone(claims)
		delete(c, "certificate_holder")
		delete(c, "eidas_cert")
		if vc, ok := c["vc"].(map[string]any); ok {
			vc = maps.Clone(vc)
			delete(vc, "issuer") // the issuer of the access token, the same for everybody
			c["vc"] = vc
		}
		raw, _ := json.Marshal(c)
		for _, holderData := range []string{sealHolder, "G87936159", "ALASTRIA", "Calle de Alastria", "Madrid", "28001", "seal@alastria"} {
			if strings.Contains(string(raw), holderData) {
				t.Errorf("%s of %s carries %q of the holder: %s", name, o.id, holderData, raw)
			}
		}
	}

	// The certificate, the evidence of the authentication, is the seal as issued to the holder
	der, _ := base64.StdEncoding.DecodeString(fmt.Sprint(id["eidas_cert"]))
	if cert, err := x509.ParseCertificate(der); err != nil || !cert.Equal(seal) {
		t.Errorf("eidas_cert of %s is not the seal: %v", o.id, err)
	}
}

// TestCededSealsOfTwoOrganizations registers and authenticates two companies with simulated seals
// of Alastria ceded to each of them (same holder, same serialNumber G87936159), with the profile
// of the DigitelTS sample, from the certificate received by CertSec to the tokens of the relying
// party. Their identities, registrations, DIDs and powers must never mix, between them nor with
// Alastria, also when they authenticate again, renew their seal or reuse their SSO session.
func TestCededSealsOfTwoOrganizations(t *testing.T) {
	env := newE2EEnv(t)
	s := env.s
	ca := newSimulatedCA(t)
	orgs := []organization{
		{sealBeneficiary, "ACME SARL", "jean@acme.example", "FR"},
		{"VATNL-NL123456789B01", "Tulip BV", "anna@tulip.example", "NL"},
	}
	cookies := map[string]*http.Cookie{}
	for _, o := range orgs {
		header, seal := ca.cededSeal(t, sealCN(o.id))
		if !strings.Contains(seal.Subject.String(), "SERIALNUMBER=G87936159") {
			t.Fatalf("the simulated seal is not issued to the holder: %s", seal.Subject)
		}

		dss := env.dssCalls()
		p, cookie := env.register(t, header, o)
		cookies[o.id] = cookie

		// CertAuth validated the seal itself as eIDAS, and kept the subject of the holder as evidence
		accepted := p.Completed().Certificate
		if !accepted.CededSeal || !accepted.EIDASCertificate || env.dssCalls() != dss+1 || !accepted.Certificate.Equal(seal) {
			t.Fatalf("%s: not accepted as a ceded eIDAS seal: %+v", o.id, accepted)
		}
		if h := accepted.Holder; h == nil || h.OrganizationIdentifier != sealHolder || h.SerialNumber != "G87936159" ||
			h.Organization != "ASOCIACION CONSORCIO RED ALASTRIA" || h.CommonName != sealCN(o.id) || h.StreetAddress != "Calle de Alastria 1" {
			t.Fatalf("%s: subject of the holder not kept as it is: %+v", o.id, h)
		}

		id, at := env.tokens(t, p)
		checkCededSealTokens(t, o, seal, id, at)

		// 2. Authenticating again with the same seal: same identity, without registering again
		id, at = env.tokens(t, env.login(t, header, o.id))
		checkCededSealTokens(t, o, seal, id, at)

		// 3. A renewed seal (new key and serial number, same beneficiary): same identity
		renewedHeader, renewed := ca.cededSeal(t, sealCN(o.id))
		if renewed.SerialNumber.Cmp(seal.SerialNumber) == 0 {
			t.Fatalf("the renewed seal is the same certificate")
		}
		id, at = env.tokens(t, env.login(t, renewedHeader, o.id))
		checkCededSealTokens(t, o, renewed, id, at)
	}

	// 4. Each SSO session gives the identity of its own organization
	for _, o := range orgs {
		id, at := env.tokens(t, env.loginWithSSO(t, cookies[o.id]))
		checkClaims(t, "SSO ID token", id, map[string]any{"sub": o.id, "user_identifier": o.id, "organization": o.name, "power": managementPowers(o.id)})
		checkClaims(t, "SSO access token", at, map[string]any{"vc.credentialSubject.mandate.mandator.id": "did:elsi:" + o.id})
	}

	// Independent registrations, and the one of Alastria unchanged
	for _, o := range orgs {
		var name, country, email string
		if err := env.raw.QueryRow(`SELECT organization, country, email FROM registrations WHERE organization_identifier = ?`, o.id).Scan(&name, &country, &email); err != nil {
			t.Fatalf("registration of %s: %v", o.id, err)
		}
		if name != o.name || country != o.country || email != o.email {
			t.Fatalf("registration of %s: %q %q %q", o.id, name, country, email)
		}
		if ev, err := s.db.GetRegistrationEvidence(o.id); err != nil || len(ev.Timestamp) == 0 {
			t.Fatalf("registration of %s without timestamped evidence: %v", o.id, err)
		}
	}
	var name, country, email string
	var count int
	if err := env.raw.QueryRow(`SELECT organization, country, email FROM registrations WHERE organization_identifier = ?`, sealHolder).Scan(&name, &country, &email); err != nil ||
		name != "ALASTRIA" || country != "ES" || email != "alastria@example.com" {
		t.Fatalf("registration of Alastria changed: %q %q %q %v", name, country, email, err)
	}
	if err := env.raw.QueryRow(`SELECT count(*) FROM registrations`).Scan(&count); err != nil || count != 3 {
		t.Fatalf("%d registrations, want Alastria and the two companies", count)
	}

	// TMF and Management received each company on its own, never Alastria
	for name, r := range map[string]*recorder{"TMF": env.tmf, "Management": env.management} {
		all := r.all()
		for _, line := range strings.Split(all, "\n") {
			if strings.Contains(line, orgs[0].id) && strings.Contains(line, orgs[1].id) {
				t.Fatalf("%s request mixing both companies: %s", name, line)
			}
		}
		if !strings.Contains(all, orgs[0].id) || !strings.Contains(all, orgs[1].id) || strings.Contains(all, sealHolder) || strings.Contains(all, "G87936159") {
			t.Fatalf("%s requests:\n%s", name, all)
		}
	}
}

// TestOrdinaryCertificatesWithCededSeals checks that recognising ceded seals changes nothing for the
// other certificates: a seal of a company in its own name and a personal certificate of a
// representative of Alastria itself keep their own identity, without the ceded seal claims.
func TestOrdinaryCertificatesWithCededSeals(t *testing.T) {
	env := newE2EEnv(t)
	ca := newSimulatedCA(t)

	// A company with a seal in its own name: the organization, NIF and name of the certificate
	o := organization{"VATES-B00000000", "OWN SEAL S.L.", "admin@ownseal.example", "ES"}
	header, _ := ca.ownSeal(t, o.name, o.id, "B00000000")
	p, _ := env.register(t, header, o)
	if accepted := p.Completed().Certificate; accepted.CededSeal || accepted.Holder != nil {
		t.Fatalf("own seal taken as a ceded seal: %+v", accepted)
	}
	id, at := env.tokens(t, p)
	checkClaims(t, "ID token", id, map[string]any{
		"sub": o.id, "organization_identifier": o.id, "user_identifier": "B00000000", "serial_number": "B00000000",
		"organization": o.name, "ceded_seal": nil, "certificate_holder": nil,
	})
	checkClaims(t, "access token", at, map[string]any{
		"vc.credentialSubject.mandate.mandatee.id": "B00000000", "vc.credentialSubject.mandate.mandator.id": "did:elsi:" + o.id,
		"ceded_seal": nil, "certificate_holder": nil,
	})

	// A legal representative of Alastria (a natural person): Alastria itself, already registered
	header, _ = ca.seal(t, pkix.Name{
		CommonName: "MARIA GARCIA LOPEZ", SerialNumber: "IDCES-12345678Z",
		Organization: []string{"ASOCIACION CONSORCIO RED ALASTRIA"}, Country: []string{"ES"},
		ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: oidOrganizationIdentifer, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(sealHolder)}},
			{Type: asn1.ObjectIdentifier{2, 5, 4, 42}, Value: "MARIA"},
			{Type: asn1.ObjectIdentifier{2, 5, 4, 4}, Value: "GARCIA LOPEZ"},
		},
	})
	id, at = env.tokens(t, env.login(t, header, sealHolder))
	checkClaims(t, "ID token", id, map[string]any{
		"sub": sealHolder, "organization_identifier": sealHolder, "user_identifier": "IDCES-12345678Z",
		"organization": "ASOCIACION CONSORCIO RED ALASTRIA", "given_name": "MARIA", "ceded_seal": nil, "certificate_holder": nil,
		"power": managementPowers(sealHolder),
	})
	checkClaims(t, "access token", at, map[string]any{"vc.credentialSubject.mandate.mandatee.id": "IDCES-12345678Z", "certificate_holder": nil})
}

// TestSimulatedSealCommonNames presents simulated seals of Alastria with different commonNames:
// only those naming another organization with its country are accepted, for that organization.
func TestSimulatedSealCommonNames(t *testing.T) {
	env := newE2EEnv(t)
	ca := newSimulatedCA(t)
	cases := []struct {
		cn   string
		want string // organization accepted; empty: rejected as not authorized
	}{
		{sealCN("VATFR-12345678901"), "VATFR-FR12345678901"},
		{"12345678Z JUAN GARCIA LOPEZ (R: VATES-B90000006)", "VATES-B90000006"},
		{"VATFR-12345678901", ""},                 // the identifier alone, without the representative
		{"VATFR-12345678901 onboarding ISBE", ""}, // the former format
		{sealCN("NTRDE-HRB123456"), "NTRDE-HRB123456"},
		{sealCN("NL:KVK-A12345678"), "NL:KVK-A12345678"},
		{sealCN("NTRGB-ISBELAB0001"), "NTRGB-ISBELAB0001"},
		{"TEST S.L.", ""},                         // the name, as in the DigitelTS sample
		{"ASOCIACION CONSORCIO RED ALASTRIA", ""}, // an own seal of Alastria
		{sealCN(sealHolder), ""},                  // ceded to Alastria
		{sealCN("12345678901"), ""},               // no country
		{sealCN("FR12345678901"), ""},             // VAT number without the ETSI prefix: scheme not stated
		{sealCN("B90000006"), ""},                 // bare NIF: the C=ES of the seal is the holder's, not used
		// The same organization in other spellings gets its canonical identifier (ISBECORE-421)
		{sealCN("VATFR-FR12345678901"), "VATFR-FR12345678901"},
		{sealCN("vatde-de123456789"), "VATDE-DE123456789"},
		{sealCN("VATES-ESB90000006"), "VATES-B90000006"},
		{sealCN("ES:VAT-B90000006"), "VATES-B90000006"},
		{sealCN("VATGR-123456789"), "VATEL-EL123456789"},
		// International numbers are accepted as written, with a letter after the hyphen
		{sealCN("VATCH-CHE-123.456.789"), "VATCH-CHE123456789"},
		{sealCN("VATBR-12345678000190"), "VATBR-BR12345678000190"},
		{sealCN("VATES-B9000000"), "VATES-B9000000"},
		// Rejected instead of guessed
		{sealCN("VATXX-123456789"), ""}, // not a country
		{sealCN("NTREU-12345678"), ""},  // not a country
		// No letter right after a single hyphen: the DID signer would reject it
		{sealCN("NTRNL-12345678"), ""},
		{sealCN("NL:KVK-12345678"), ""},
		{sealCN("NTRNL-KVK-12345678"), ""},
		{sealCN("VATES-12345678Z"), ""}, // NIF of a natural person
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
