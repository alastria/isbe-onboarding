package certauth

import (
	"bytes"
	"encoding/json"
	stdhtml "html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/alastria/isbe-onboarding/internal/models"
	"github.com/alastria/isbe-onboarding/internal/tmfservice"
	"github.com/alastria/isbe-onboarding/tsaservice"
	"github.com/alastria/isbe-onboarding/tsaservice/tsatest"
	"github.com/alastria/isbe-onboarding/types"
	"github.com/gofiber/fiber/v2"
)

// Tests of the preview of the contract PDF before it is accepted (ISBEMAIN-115).

// fakeGenerator replaces the generation of the PDF: each call makes a different PDF.
func fakeGenerator(e *testEnv) *atomic.Int32 {
	var calls atomic.Int32
	e.s.generateContract = func(form *models.ContractForm, _ types.Profile, _ string, isEnglish bool) ([]byte, error) {
		n := calls.Add(1)
		return []byte("%PDF-1.7 " + form.OrganizationName + " " + form.RepresentativeName + " " + string(rune('0'+n)) + "\n%%EOF\n"), nil
	}
	return &calls
}

// reviewForm is the form of the contract step sent to the review step.
func reviewForm(p *models.AuthProcess, name string) url.Values {
	return url.Values{
		"auth_code":            {p.Code},
		"organization_name":    {"Test Organization"},
		"organization_country": {"NL"},
		"representative_name":  {name},
		"representative_email": {"user@example.com"},
		"contract_base":        {"on"},
		"contract_basic":       {"on"},
	}
}

var hiddenInput = regexp.MustCompile(`<input type="hidden" name="([a-z_]+)" value="([^"]*)">`)

// acceptForm returns the data that the review page sends when the contract is accepted.
func acceptForm(t *testing.T, page string) url.Values {
	t.Helper()
	end := strings.Index(page, "</form>")
	if end < 0 {
		t.Fatalf("no contract form in the review page: %.300s", page)
	}
	v := url.Values{}
	for _, m := range hiddenInput.FindAllStringSubmatch(page[:end], -1) {
		v.Set(m[1], stdhtml.UnescapeString(m[2]))
	}
	return v
}

// withRegistrationServices gives the test server a TSA, a TMF server and a management system. It
// returns the TSA and a function that returns the contracts sent to the management system.
func withRegistrationServices(t *testing.T, e *testEnv) (*tsaservice.TSAService, func() [][]byte) {
	t.Helper()
	// CreateRegistration writes the contracts to the relative path data/contracts
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("data/contracts", 0o755); err != nil {
		t.Fatal(err)
	}

	tsaSrv := tsatest.New(t).NewServer(t)
	inter := filepath.Join(t.TempDir(), "inter.pem")
	if err := os.WriteFile(inter, []byte(tsaSrv.Authority.IntermediatePEM()), 0o600); err != nil {
		t.Fatal(err)
	}
	tsa, err := tsaservice.NewTSAService(&tsaservice.TSAConfig{
		TSAURL:            tsaSrv.URL + "/tsa",
		TSAUser:           tsatest.User,
		TSAPassword:       tsatest.Password,
		TrustAnchorsPEM:   tsaSrv.Authority.RootPEM(),
		IntermediatesFile: inter,
		AllowInsecure:     true,
	}, tsaservice.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var sent [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/tmf"):
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/management":
			file, _, err := r.FormFile("contract")
			if err != nil {
				t.Errorf("management: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			pdf, _ := io.ReadAll(file)
			mu.Lock()
			sent = append(sent, pdf)
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]string{"organization_identifier": r.FormValue("organization_identifier"), "power": "powers"})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)

	e.s.tsaService = tsa
	e.s.tmfService = &tmfservice.TMFService{BaseURL: srv.URL + "/tmf"}
	e.s.managementURL = srv.URL + "/management"
	return tsa, func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return sent
	}
}

func TestContractPreviewIsTheDocumentSigned(t *testing.T) {
	for _, english := range []bool{false, true} {
		t.Run(map[bool]string{false: "es", true: "en"}[english], func(t *testing.T) {
			e := newTestEnv(t, types.PROFILE_ISBE_PRO, "")
			tsa, sentToManagement := withRegistrationServices(t, e)
			calls := fakeGenerator(e)
			cd := newCertData(t, testOrgID, true)
			e.approve(t, cd)
			p := e.newAuthProcess(cd, true, false)
			setEmail(p, "user@example.com")
			suffix := ""
			if english {
				suffix = "/en"
			}

			// The review page has the button to see the PDF
			_, page := e.do(t, postForm(presentContractForAcceptanceEndpoint+suffix, reviewForm(p, "Jane Doe")))
			if !strings.Contains(page, `action="`+contractPreviewEndpoint+suffix+`"`) || !strings.Contains(page, `form="contract_preview_form"`) {
				t.Fatalf("no preview button in the review page: %.300s", page)
			}

			// The preview returns the PDF, not cached, and the same file every time
			preview := func() []byte {
				resp, body := e.do(t, postForm(contractPreviewEndpoint+suffix, url.Values{"auth_code": {p.Code}}))
				if resp.StatusCode != fiber.StatusOK || resp.Header.Get("Content-Type") != "application/pdf" ||
					!strings.Contains(resp.Header.Get("Cache-Control"), "no-store") ||
					!strings.HasPrefix(resp.Header.Get("Content-Disposition"), "inline") {
					t.Fatalf("preview: status %d headers %v: %.200s", resp.StatusCode, resp.Header, body)
				}
				return []byte(body)
			}
			pdf := preview()
			if again := preview(); !bytes.Equal(again, pdf) || calls.Load() != 1 {
				t.Fatalf("the preview was generated again: %d generations", calls.Load())
			}

			// Nothing is stored or sent before the contract is accepted
			if ev, _ := e.s.db.GetRegistrationEvidence(testOrgID); ev != nil || len(sentToManagement()) != 0 {
				t.Fatalf("contract stored or sent before it is accepted")
			}

			// The contract accepted is the PDF of the preview: timestamped, archived and sent
			resp, body := e.do(t, postForm(contractAcceptedEndpoint+suffix, acceptForm(t, page)))
			if resp.StatusCode != fiber.StatusFound {
				t.Fatalf("accept: status %d: %.300s", resp.StatusCode, body)
			}
			if calls.Load() != 1 {
				t.Fatalf("the contract was generated again when accepted: %d generations", calls.Load())
			}
			ev, err := e.s.db.GetRegistrationEvidence(testOrgID)
			if err != nil || ev == nil {
				t.Fatalf("no registration: %v", err)
			}
			archived, err := os.ReadFile(ev.ContractDocumentPath)
			if err != nil || !bytes.Equal(archived, pdf) {
				t.Fatalf("the archived contract is not the preview (%v)", err)
			}
			if _, err := e.s.db.VerifyRegistrationEvidence(tsa.Verifier, testOrgID); err != nil {
				t.Fatalf("the timestamp of the preview does not verify: %v", err)
			}
			if sent := sentToManagement(); len(sent) != 1 || !bytes.Equal(sent[0], pdf) {
				t.Fatalf("the contract sent to the management system is not the preview")
			}
		})
	}
}

// Without a preview, the contract is generated when it is accepted, as before.
func TestContractAcceptedWithoutPreview(t *testing.T) {
	e := newTestEnv(t, types.PROFILE_ISBE_PRO, "")
	_, sentToManagement := withRegistrationServices(t, e)
	calls := fakeGenerator(e)
	cd := newCertData(t, testOrgID, true)
	e.approve(t, cd)
	p := e.newAuthProcess(cd, true, false)
	setEmail(p, "user@example.com")

	_, page := e.do(t, postForm(presentContractForAcceptanceEndpoint, reviewForm(p, "Jane Doe")))
	if resp, body := e.do(t, postForm(contractAcceptedEndpoint, acceptForm(t, page))); resp.StatusCode != fiber.StatusFound {
		t.Fatalf("accept: status %d: %.300s", resp.StatusCode, body)
	}
	if calls.Load() != 1 || len(sentToManagement()) != 1 {
		t.Fatalf("%d generations, %d contracts sent", calls.Load(), len(sentToManagement()))
	}
}

func TestContractPreviewRefused(t *testing.T) {
	e := newTestEnv(t, types.PROFILE_ISBE_PRO, "")
	calls := fakeGenerator(e)
	cd := newCertData(t, testOrgID, true)
	e.approve(t, cd)

	preview := func(path string, p *models.AuthProcess) (int, string) {
		resp, body := e.do(t, postForm(path, url.Values{"auth_code": {p.Code}}))
		if resp.Header.Get("Content-Type") == "application/pdf" {
			t.Fatalf("%s: PDF returned", path)
		}
		return resp.StatusCode, body
	}

	// The email has not been verified
	p := e.newAuthProcess(cd, true, false)
	_, attempt, _ := p.CertificateResult()
	p.SetEmailVerification(attempt, "user@example.com", "123456")
	p.SetReviewedContract(attempt, models.ContractForm{RepresentativeEmail: "user@example.com"}, false)
	if status, body := preview(contractPreviewEndpoint, p); status != fiber.StatusBadRequest || !strings.Contains(body, "no se ha verificado") {
		t.Fatalf("unverified email: status %d: %.300s", status, body)
	}
	if status, body := preview(contractPreviewEndpoint+"/en", p); status != fiber.StatusBadRequest || !strings.Contains(body, "has not been verified") {
		t.Fatalf("unverified email (en): status %d: %.300s", status, body)
	}

	// The contract has not been reviewed
	p = e.newAuthProcess(cd, true, false)
	setEmail(p, "user@example.com")
	if status, body := preview(contractPreviewEndpoint, p); status != fiber.StatusBadRequest || !strings.Contains(body, "no se ha revisado") {
		t.Fatalf("not reviewed: status %d: %.300s", status, body)
	}

	// The certificate has not been accepted, or the process does not exist
	if status, _ := preview(contractPreviewEndpoint, e.newAuthProcess(cd, false, false)); status != fiber.StatusBadRequest {
		t.Fatalf("certificate not accepted: status %d", status)
	}
	if status, _ := preview(contractPreviewEndpoint, &models.AuthProcess{Code: "unknown"}); status != fiber.StatusBadRequest {
		t.Fatalf("unknown process: status %d", status)
	}

	// The contract of a completed authentication can not be seen any more
	p = e.newAuthProcess(cd, true, false)
	setEmail(p, "user@example.com")
	e.do(t, postForm(presentContractForAcceptanceEndpoint, reviewForm(p, "Jane Doe")))
	_, attempt, _ = p.CertificateResult()
	p.CompleteCertificateFlow(attempt, cd, "user@example.com", "")
	if status, _ := preview(contractPreviewEndpoint, p); status != fiber.StatusBadRequest {
		t.Fatalf("completed authentication: status %d", status)
	}

	if calls.Load() != 0 {
		t.Fatalf("PDF generated for a refused preview")
	}
}

// The contract is reviewed with other data in another tab: accepting the first one is rejected,
// and the reviewed contract is shown again.
func TestContractAcceptedWithDataOtherThanReviewed(t *testing.T) {
	e := newTestEnv(t, types.PROFILE_ISBE_PRO, "")
	_, sentToManagement := withRegistrationServices(t, e)
	fakeGenerator(e)
	cd := newCertData(t, testOrgID, true)
	e.approve(t, cd)
	p := e.newAuthProcess(cd, true, false)
	setEmail(p, "user@example.com")

	_, first := e.do(t, postForm(presentContractForAcceptanceEndpoint, reviewForm(p, "Jane Doe")))
	e.do(t, postForm(presentContractForAcceptanceEndpoint, reviewForm(p, "John Roe")))

	resp, body := e.do(t, postForm(contractAcceptedEndpoint, acceptForm(t, first)))
	if resp.StatusCode != fiber.StatusConflict || !strings.Contains(body, `value="John Roe"`) || strings.Contains(body, "Jane Doe") {
		t.Fatalf("accepting other data: status %d: %.300s", resp.StatusCode, body)
	}
	if ev, _ := e.s.db.GetRegistrationEvidence(testOrgID); ev != nil || len(sentToManagement()) != 0 {
		t.Fatalf("contract stored or sent with data other than the reviewed ones")
	}

	// The contract shown again, the one reviewed last, can be accepted
	if resp, body := e.do(t, postForm(contractAcceptedEndpoint, acceptForm(t, body))); resp.StatusCode != fiber.StatusFound {
		t.Fatalf("accepting the reviewed contract: status %d: %.300s", resp.StatusCode, body)
	}
	if sent := sentToManagement(); len(sent) != 1 || !bytes.Contains(sent[0], []byte("John Roe")) {
		t.Fatalf("the contract sent is not the reviewed one")
	}
}
