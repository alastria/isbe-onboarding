package certauth

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alastria/isbe-onboarding/internal/models"
	"github.com/alastria/isbe-onboarding/internal/tmfservice"
	"github.com/alastria/isbe-onboarding/tsaservice"
	"github.com/alastria/isbe-onboarding/tsaservice/tsatest"
	"github.com/alastria/isbe-onboarding/types"
	"github.com/gofiber/fiber/v2"
)

// Tests of the last step of the onboarding (ISBECORE-633): the acceptance of the contract must be
// idempotent for the requests of one onboarding, safe under concurrent requests and resumable
// after a partial failure, without duplicating registrations or external side effects.

// fakeManagement is the Management API. It counts the notifications (POST) and can fail them or
// hold them until released.
type fakeManagement struct {
	posts, deletes atomic.Int32
	fail           atomic.Bool
	entered        chan struct{} // receives a value when a POST arrives, if not nil
	release        chan struct{} // a POST waits for it, if not nil
	lastContract   atomic.Pointer[string]
}

func (m *fakeManagement) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodDelete:
		m.deletes.Add(1)
		w.WriteHeader(http.StatusOK)
	case http.MethodPost:
		m.posts.Add(1)
		if m.entered != nil {
			m.entered <- struct{}{}
		}
		if m.release != nil {
			<-m.release
		}
		if m.fail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f, _, err := r.FormFile("contract"); err == nil {
			b, _ := io.ReadAll(f)
			contract := string(b)
			m.lastContract.Store(&contract)
		}
		json.NewEncoder(w).Encode(map[string]any{"organization_identifier": r.FormValue("organization_identifier"), "power": `["onboarding"]`})
	}
}

// fakeTMF is the TMForum server. It counts the organizations created.
type fakeTMF struct {
	creates atomic.Int32
}

func (f *fakeTMF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		f.creates.Add(1)
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{}`))
		return
	}
	w.Write([]byte(`[]`))
}

type acceptanceEnv struct {
	*testEnv
	mgmt *fakeManagement
	tmf  *fakeTMF
}

func newAcceptanceEnv(t *testing.T, profile types.Profile) *acceptanceEnv {
	t.Helper()
	// CreateRegistration writes the contracts to the relative path data/contracts.
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("data/contracts", 0o755); err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t, profile, "")

	srv := tsatest.New(t).NewServer(t)
	inter := filepath.Join(t.TempDir(), "inter.pem")
	if err := os.WriteFile(inter, []byte(srv.Authority.IntermediatePEM()), 0o600); err != nil {
		t.Fatal(err)
	}
	tsa, err := tsaservice.NewTSAService(&tsaservice.TSAConfig{
		TSAURL: srv.URL + "/tsa", TSAUser: tsatest.User, TSAPassword: tsatest.Password,
		TrustAnchorsPEM: srv.Authority.RootPEM(), IntermediatesFile: inter, AllowInsecure: true,
	}, tsaservice.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}
	e.s.tsaService = tsa
	e.s.generateContract = func(form *models.ContractForm, _ types.Profile, _ string, _ bool) ([]byte, error) {
		return []byte("%PDF-1.4 contract of " + form.OrganizationNif + " " + form.RepresentativeName), nil
	}

	mgmt, tmf := &fakeManagement{}, &fakeTMF{}
	mgmtSrv, tmfSrv := httptest.NewServer(mgmt), httptest.NewServer(tmf)
	t.Cleanup(mgmtSrv.Close)
	t.Cleanup(tmfSrv.Close)
	e.s.managementURL = mgmtSrv.URL
	if e.s.tmfService, err = tmfservice.NewTMFService(&tmfservice.TMFClientConfig{BaseURL: tmfSrv.URL}); err != nil {
		t.Fatal(err)
	}
	return &acceptanceEnv{testEnv: e, mgmt: mgmt, tmf: tmf}
}

// readyProcess returns an authentication process ready for the acceptance of the contract: the
// certificate accepted and the email verified.
func (e *acceptanceEnv) readyProcess(t *testing.T, cd *models.CertificateData) *models.AuthProcess {
	t.Helper()
	p := e.newAuthProcess(cd, true, false)
	setEmail(p, "user@example.com")
	return p
}

func acceptForm(p *models.AuthProcess) url.Values {
	return url.Values{
		"auth_code": {p.Code}, "representative_email": {"user@example.com"}, "representative_name": {"Jane Doe"},
		"organization_name": {"Test Organization"}, "organization_country": {"NL"}, "organization_address": {"Street 1"},
		"contract_base": {"on"}, "contract_basic": {"on"},
	}
}

func (e *acceptanceEnv) accept(t *testing.T, p *models.AuthProcess) (*http.Response, string) {
	t.Helper()
	return e.do(t, postForm(contractAcceptedEndpoint, acceptForm(p)))
}

func (e *acceptanceEnv) registrations(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.raw.QueryRow(`SELECT count(*) FROM registrations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func contractFiles(t *testing.T) int {
	t.Helper()
	files, err := filepath.Glob("data/contracts/*")
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

// redirectsToRP reports whether the response completes the onboarding: a redirect to the relying
// party with the authorization code, and the SSO cookie.
func redirectsToRP(resp *http.Response, p *models.AuthProcess) bool {
	hasCookie := false
	for _, c := range resp.Cookies() {
		hasCookie = hasCookie || c.Value != ""
	}
	return resp.StatusCode == fiber.StatusFound && hasCookie &&
		resp.Header.Get("Location") == fmt.Sprintf("%s?code=%s", testRedirectURL, p.Code)
}

// expectEffects checks the registrations, contract files, TMF organizations and Management
// notifications.
func (e *acceptanceEnv) expectEffects(t *testing.T, registrations, files, tmfCreates, mgmtPosts int) {
	t.Helper()
	got := []int{e.registrations(t), contractFiles(t), int(e.tmf.creates.Load()), int(e.mgmt.posts.Load())}
	want := []int{registrations, files, tmfCreates, mgmtPosts}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("registrations, contract files, TMF creations, Management notifications: got %v, want %v", got, want)
		}
	}
}

// 1. The normal acceptance registers the organization once and redirects to the RP.
func TestContractAccepted(t *testing.T) {
	e := newAcceptanceEnv(t, types.PROFILE_ISBE_PRO)
	cd := newCertData(t, testOrgID, true)
	e.approve(t, cd)
	p := e.readyProcess(t, cd)

	resp, body := e.accept(t, p)
	if !redirectsToRP(resp, p) {
		t.Fatalf("status %d location %q: %.300s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	e.expectEffects(t, 1, 1, 1, 1)
	if done := p.Completed(); done == nil || done.Powers != `["onboarding"]` {
		t.Fatalf("flow not completed with the powers: %+v", done)
	}
	if status, claims := e.exchange(t, p); status != fiber.StatusOK || !strings.Contains(claims, testOrgID) {
		t.Fatalf("token exchange: %d %s", status, claims)
	}
}

// 3. Requests of the same onboarding that arrive while the first one is still running (a double
// click on "Aceptar y firmar") wait for it and get its result, without side effects of their own.
func TestConcurrentContractAcceptance(t *testing.T) {
	e := newAcceptanceEnv(t, types.PROFILE_ISBE_PRO)
	cd := newCertData(t, testOrgID, true)
	e.approve(t, cd)
	p := e.readyProcess(t, cd)

	// The first request is held in the Management notification, after the registration is stored.
	e.mgmt.entered, e.mgmt.release = make(chan struct{}, 10), make(chan struct{})
	type result struct {
		resp *http.Response
		body string
	}
	results := make(chan result, 5)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); resp, body := e.accept(t, p); results <- result{resp, body} }()
	select {
	case <-e.mgmt.entered:
	case r := <-results:
		t.Fatalf("the first request did not reach Management: %d %.300s", r.resp.StatusCode, r.body)
	}

	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); resp, body := e.accept(t, p); results <- result{resp, body} }()
	}
	time.Sleep(300 * time.Millisecond) // the duplicates reach the handler while the first one runs
	close(e.mgmt.release)
	wg.Wait()
	close(results)

	for r := range results {
		if !redirectsToRP(r.resp, p) {
			t.Errorf("status %d location %q: %.300s", r.resp.StatusCode, r.resp.Header.Get("Location"), r.body)
		}
	}
	e.expectEffects(t, 1, 1, 1, 1)
}

// 2. The same request after the onboarding completed (a reload, or the browser repeating it) gets
// the same redirect and stores or notifies nothing. Once the RP exchanged the code, it is refused.
func TestContractAcceptedRepeatedAfterCompletion(t *testing.T) {
	e := newAcceptanceEnv(t, types.PROFILE_ISBE_PRO)
	cd := newCertData(t, testOrgID, true)
	e.approve(t, cd)
	p := e.readyProcess(t, cd)

	if resp, body := e.accept(t, p); !redirectsToRP(resp, p) {
		t.Fatalf("first request: %d %.300s", resp.StatusCode, body)
	}
	for range 3 {
		resp, body := e.accept(t, p)
		if resp.StatusCode != fiber.StatusFound || resp.Header.Get("Location") != fmt.Sprintf("%s?code=%s", testRedirectURL, p.Code) {
			t.Fatalf("repeated request: %d %.300s", resp.StatusCode, body)
		}
		// The code alone does not give a new SSO session
		if len(resp.Cookies()) != 0 {
			t.Fatalf("repeated request created an SSO session")
		}
	}
	e.expectEffects(t, 1, 1, 1, 1)

	// The repetition must carry the email of the onboarding
	form := acceptForm(p)
	form.Set("representative_email", "other@example.com")
	if resp, _ := e.do(t, postForm(contractAcceptedEndpoint, form)); resp.StatusCode == fiber.StatusFound {
		t.Fatalf("repetition accepted with another email")
	}

	if status, _ := e.exchange(t, p); status != fiber.StatusOK {
		t.Fatalf("token exchange: %d", status)
	}
	if resp, body := e.accept(t, p); resp.StatusCode == fiber.StatusFound || !strings.Contains(body, "not found") {
		t.Fatalf("request after the code was exchanged: %d %.300s", resp.StatusCode, body)
	}
	e.expectEffects(t, 1, 1, 1, 1)
}

// 4. An organization registered by another onboarding, or before this table existed, is a real
// conflict: HTTP 409, nothing timestamped, stored or notified, and the flow is not completed.
func TestContractAcceptedForAnOrganizationAlreadyRegistered(t *testing.T) {
	t.Run("legacy registration", func(t *testing.T) {
		e := newAcceptanceEnv(t, types.PROFILE_ISBE_PRO)
		cd := newCertData(t, testOrgID, true)
		e.approve(t, cd)
		if _, err := e.raw.Exec(`INSERT INTO registrations (organization_identifier, email) VALUES (?, 'old@example.com')`, testOrgID); err != nil {
			t.Fatal(err)
		}
		p := e.readyProcess(t, cd)
		resp, body := e.accept(t, p)
		if resp.StatusCode != fiber.StatusConflict || !strings.Contains(body, "ya está registrada") {
			t.Fatalf("status %d: %.300s", resp.StatusCode, body)
		}
		e.expectEffects(t, 1, 0, 0, 0)
		if p.Completed() != nil {
			t.Fatalf("flow completed for a conflict")
		}
	})

	t.Run("completed by another onboarding", func(t *testing.T) {
		e := newAcceptanceEnv(t, types.PROFILE_ISBE_PRO)
		first, second := newCertData(t, testOrgID, true), newCertData(t, testOrgID, true)
		e.approve(t, first)
		e.approve(t, second)
		if resp, _ := e.accept(t, e.readyProcess(t, first)); resp.StatusCode != fiber.StatusFound {
			t.Fatalf("first onboarding: %d", resp.StatusCode)
		}
		// Another authentication with the same certificate, and another certificate of the organization
		for _, cd := range []*models.CertificateData{first, second} {
			p := e.readyProcess(t, cd)
			resp, body := e.accept(t, p)
			if resp.StatusCode != fiber.StatusConflict || !strings.Contains(body, "ya está registrada") || p.Completed() != nil {
				t.Fatalf("status %d: %.300s", resp.StatusCode, body)
			}
		}
		e.expectEffects(t, 1, 1, 1, 1)
	})

	t.Run("concurrent onboardings of one organization", func(t *testing.T) {
		e := newAcceptanceEnv(t, types.PROFILE_ISBE_PRO)
		var procs []*models.AuthProcess
		for range 4 {
			cd := newCertData(t, testOrgID, true)
			e.approve(t, cd)
			procs = append(procs, e.readyProcess(t, cd))
		}
		var wg sync.WaitGroup
		var ok, conflict atomic.Int32
		for _, p := range procs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				switch resp, _ := e.accept(t, p); resp.StatusCode {
				case fiber.StatusFound:
					ok.Add(1)
				case fiber.StatusConflict:
					conflict.Add(1)
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 1 || conflict.Load() != 3 {
			t.Fatalf("%d completed, %d conflicts", ok.Load(), conflict.Load())
		}
		e.expectEffects(t, 1, 1, 1, 1)
	})

	t.Run("the test organization can be onboarded again", func(t *testing.T) {
		e := newAcceptanceEnv(t, types.PROFILE_ISBE_DEV)
		for range 2 {
			cd := newCertData(t, "VATES-12345678J", true)
			e.approve(t, cd)
			p := e.readyProcess(t, cd)
			if resp, body := e.accept(t, p); !redirectsToRP(resp, p) {
				t.Fatalf("status %d: %.300s", resp.StatusCode, body)
			}
		}
		e.expectEffects(t, 1, 2, 2, 2)
	})
}

// 5. An invalid, expired or foreign auth code, or another identity, stores and notifies nothing.
func TestContractAcceptedWithoutAValidProcess(t *testing.T) {
	e := newAcceptanceEnv(t, types.PROFILE_ISBE_PRO)
	cd, other := newCertData(t, testOrgID, true), newCertData(t, "NTRNL-87654321", true)
	e.approve(t, cd)
	e.approve(t, other)

	// Unknown code
	form := acceptForm(e.readyProcess(t, cd))
	form.Set("auth_code", "not-a-code")
	if resp, body := e.do(t, postForm(contractAcceptedEndpoint, form)); resp.StatusCode == fiber.StatusFound || !strings.Contains(body, "not found") {
		t.Fatalf("unknown code: %d %.200s", resp.StatusCode, body)
	}

	// Expired code
	p := e.readyProcess(t, cd)
	e.s.authprocCache.Delete(p.Code)
	if resp, body := e.accept(t, p); resp.StatusCode == fiber.StatusFound || !strings.Contains(body, "not found") {
		t.Fatalf("expired code: %d %.200s", resp.StatusCode, body)
	}

	// The email of another representative
	p = e.readyProcess(t, cd)
	form = acceptForm(p)
	form.Set("representative_email", "other@example.com")
	if resp, _ := e.do(t, postForm(contractAcceptedEndpoint, form)); resp.StatusCode == fiber.StatusFound {
		t.Fatalf("accepted with another email")
	}

	// A new certificate in the process (another identity) that CertAuth did not accept
	p.SetCertificate(p.StartCertificateAttempt(), other)
	setEmail(p, "user@example.com")
	if resp, body := e.accept(t, p); resp.StatusCode == fiber.StatusFound || !strings.Contains(body, "has not been accepted") {
		t.Fatalf("certificate not accepted: %d %.200s", resp.StatusCode, body)
	}

	// A withdrawn approval
	p = e.readyProcess(t, cd)
	e.withdraw(t, cd)
	if resp, body := e.accept(t, p); resp.StatusCode == fiber.StatusFound || !strings.Contains(body, "has not been accepted") {
		t.Fatalf("withdrawn approval: %d %.200s", resp.StatusCode, body)
	}

	e.expectEffects(t, 0, 0, 0, 0)
}

// 6. A failure after the registration was stored (a request that died holding the lease) is
// resumed by a retry once its lease expires, also from a new authentication with the same
// certificate: the registration, the contract and the TMF organization are not repeated, and
// Management gets the contract that was timestamped. Another certificate cannot take it over.
func TestContractAcceptanceResumedAfterAPartialFailure(t *testing.T) {
	e := newAcceptanceEnv(t, types.PROFILE_ISBE_PRO)
	shortWait(t)
	cd, other := newCertData(t, testOrgID, true), newCertData(t, testOrgID, true)
	e.approve(t, cd)
	e.approve(t, other)

	// The contract generation fails before anything is stored: a retry starts again
	generate := e.s.generateContract
	e.s.generateContract = func(*models.ContractForm, types.Profile, string, bool) ([]byte, error) {
		return nil, fmt.Errorf("weasyprint failed")
	}
	p := e.readyProcess(t, cd)
	if resp, body := e.accept(t, p); resp.StatusCode != fiber.StatusInternalServerError || strings.Contains(body, "weasyprint") {
		t.Fatalf("status %d: %.300s", resp.StatusCode, body)
	}
	e.expectEffects(t, 0, 0, 0, 0)
	e.s.generateContract = generate

	// The registration and TMF are done, then the request dies holding the lease
	e.mgmt.fail.Store(true)
	if resp, _ := e.accept(t, p); resp.StatusCode != fiber.StatusInternalServerError {
		t.Fatalf("status %d", resp.StatusCode)
	}
	e.mgmt.fail.Store(false)
	e.setLease(t, time.Now().Add(time.Hour))

	// While the lease is held, retries wait and then answer that it is in progress
	resp, body := e.accept(t, p)
	if resp.StatusCode != fiber.StatusConflict || !strings.Contains(body, "se está procesando") {
		t.Fatalf("status %d: %.300s", resp.StatusCode, body)
	}

	// When it expires, another certificate cannot take over the stored registration
	e.setLease(t, time.Now().Add(-time.Second))
	resp, body = e.accept(t, e.readyProcess(t, other))
	if resp.StatusCode != fiber.StatusConflict || !strings.Contains(body, "otro certificado") {
		t.Fatalf("status %d: %.300s", resp.StatusCode, body)
	}

	// A new authentication with the same certificate resumes it
	p2 := e.readyProcess(t, cd)
	if resp, body := e.accept(t, p2); !redirectsToRP(resp, p2) {
		t.Fatalf("status %d: %.300s", resp.StatusCode, body)
	}
	e.expectEffects(t, 1, 1, 1, 2)
	if got := e.mgmt.lastContract.Load(); got == nil || !strings.Contains(*got, "Jane Doe") {
		t.Fatalf("Management did not get the stored contract: %v", got)
	}
}

// 7. A failure of the Management notification is retried by the same request: nothing else is
// repeated, and the RP gets its tokens.
func TestContractAcceptanceRetriedAfterAManagementFailure(t *testing.T) {
	e := newAcceptanceEnv(t, types.PROFILE_ISBE_PRO)
	cd := newCertData(t, testOrgID, true)
	e.approve(t, cd)
	p := e.readyProcess(t, cd)

	e.mgmt.fail.Store(true)
	resp, body := e.accept(t, p)
	if resp.StatusCode != fiber.StatusInternalServerError || strings.Contains(body, "status") {
		t.Fatalf("status %d: %.300s", resp.StatusCode, body)
	}
	if p.Completed() != nil {
		t.Fatalf("flow completed without Management")
	}
	e.expectEffects(t, 1, 1, 1, 1)

	e.mgmt.fail.Store(false)
	if resp, body := e.accept(t, p); !redirectsToRP(resp, p) {
		t.Fatalf("retry: %d %.300s", resp.StatusCode, body)
	}
	e.expectEffects(t, 1, 1, 1, 2)
	if status, claims := e.exchange(t, p); status != fiber.StatusOK || !strings.Contains(claims, testOrgID) {
		t.Fatalf("token exchange: %d %s", status, claims)
	}
}

// shortWait makes a request wait for another one of the same onboarding only briefly.
func shortWait(t *testing.T) {
	wait, poll := contractAcceptanceWait, contractAcceptancePoll
	contractAcceptanceWait, contractAcceptancePoll = 300*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { contractAcceptanceWait, contractAcceptancePoll = wait, poll })
}

// setLease simulates a request holding the lease of the onboarding until the given time.
func (e *acceptanceEnv) setLease(t *testing.T, until time.Time) {
	t.Helper()
	if _, err := e.raw.Exec(`UPDATE contract_acceptances SET lease_owner = 'dead-request', lease_until = ?`, until.UnixMilli()); err != nil {
		t.Fatal(err)
	}
}
