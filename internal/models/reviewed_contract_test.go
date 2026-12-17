package models

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

// reviewedProcess returns a process whose current attempt has a verified email.
func reviewedProcess() (*AuthProcess, uint64) {
	p := &AuthProcess{}
	attempt := p.StartCertificateAttempt()
	p.SetEmailVerification(attempt, "user@example.com", "123456")
	p.VerifyEmail(attempt, "user@example.com", "123456")
	return p, attempt
}

// countingGenerator returns a generator that counts its calls and makes a different PDF for each.
func countingGenerator() (func(ContractForm, bool) ([]byte, error), *atomic.Int32) {
	var calls atomic.Int32
	return func(form ContractForm, isEnglish bool) ([]byte, error) {
		n := calls.Add(1)
		return []byte(fmt.Sprintf("%%PDF %s %v %d", form.OrganizationName, isEnglish, n)), nil
	}, &calls
}

func TestReviewedContractPDFIsGeneratedOnce(t *testing.T) {
	p, attempt := reviewedProcess()
	generate, calls := countingGenerator()
	form := ContractForm{OrganizationName: "Org"}

	if _, err := p.ReviewedContractPDF(attempt, generate); !errors.Is(err, ErrNoReviewedContract) {
		t.Fatalf("PDF of a contract not reviewed: %v", err)
	}

	p.SetReviewedContract(attempt, form, false)
	first, err := p.ReviewedContractPDF(attempt, generate)
	if err != nil || first.Form != form || first.IsEnglish {
		t.Fatalf("first PDF: %+v, %v", first, err)
	}

	// The same data reviewed again (a reload of the review step) keep the PDF
	p.SetReviewedContract(attempt, form, false)
	second, _ := p.ReviewedContractPDF(attempt, generate)
	if !bytes.Equal(first.PDF, second.PDF) || calls.Load() != 1 {
		t.Fatalf("PDF generated again for the same data: %d calls", calls.Load())
	}

	// Other data, or another language, make another PDF
	p.SetReviewedContract(attempt, ContractForm{OrganizationName: "Other"}, false)
	third, _ := p.ReviewedContractPDF(attempt, generate)
	p.SetReviewedContract(attempt, ContractForm{OrganizationName: "Other"}, true)
	fourth, _ := p.ReviewedContractPDF(attempt, generate)
	if bytes.Equal(third.PDF, first.PDF) || bytes.Equal(fourth.PDF, third.PDF) || calls.Load() != 3 {
		t.Fatalf("PDF not generated for new data: %d calls", calls.Load())
	}
}

func TestReviewedContractPDFConcurrentRequests(t *testing.T) {
	p, attempt := reviewedProcess()
	generate, calls := countingGenerator()
	p.SetReviewedContract(attempt, ContractForm{OrganizationName: "Org"}, false)

	var wg sync.WaitGroup
	pdfs := make([][]byte, 10)
	for i := range pdfs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rc, err := p.ReviewedContractPDF(attempt, generate)
			if err != nil {
				t.Error(err)
			}
			pdfs[i] = rc.PDF
		}()
	}
	wg.Wait()
	for _, pdf := range pdfs {
		if !bytes.Equal(pdf, pdfs[0]) {
			t.Fatalf("concurrent requests got different PDFs")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("PDF generated %d times", calls.Load())
	}
}

func TestReviewedContractDiscarded(t *testing.T) {
	generate, _ := countingGenerator()
	form := ContractForm{OrganizationName: "Org"}

	// A new certificate attempt
	p, attempt := reviewedProcess()
	p.SetReviewedContract(attempt, form, false)
	newAttempt := p.StartCertificateAttempt()
	if _, err := p.ReviewedContractPDF(newAttempt, generate); !errors.Is(err, ErrNoReviewedContract) {
		t.Fatalf("reviewed contract kept for a new attempt: %v", err)
	}
	if p.SetReviewedContract(attempt, form, false) {
		t.Fatalf("contract reviewed for an earlier attempt")
	}

	// A new email to verify
	p, attempt = reviewedProcess()
	p.SetReviewedContract(attempt, form, false)
	p.SetEmailVerification(attempt, "other@example.com", "654321")
	if _, err := p.ReviewedContractPDF(attempt, generate); !errors.Is(err, ErrNoReviewedContract) {
		t.Fatalf("reviewed contract kept for a new email: %v", err)
	}

	// The wallet completes the authentication
	p, attempt = reviewedProcess()
	p.SetReviewedContract(attempt, form, false)
	p.CompleteWalletAuthentication(map[string]any{})
	if _, err := p.ReviewedContractPDF(attempt, generate); !errors.Is(err, ErrNoReviewedContract) {
		t.Fatalf("reviewed contract kept after the wallet: %v", err)
	}
}

// If the contract is reviewed again with other data while its PDF is generated, that PDF is not
// kept for the new data.
func TestReviewedContractChangedDuringGeneration(t *testing.T) {
	p, attempt := reviewedProcess()
	p.SetReviewedContract(attempt, ContractForm{OrganizationName: "Org"}, false)

	_, err := p.ReviewedContractPDF(attempt, func(form ContractForm, isEnglish bool) ([]byte, error) {
		p.SetReviewedContract(attempt, ContractForm{OrganizationName: "Other"}, false)
		return []byte("%PDF Org"), nil
	})
	if !errors.Is(err, ErrNoReviewedContract) {
		t.Fatalf("PDF of the old data returned: %v", err)
	}
	generate, _ := countingGenerator()
	if rc, _ := p.ReviewedContractPDF(attempt, generate); rc.Form.OrganizationName != "Other" || !bytes.Contains(rc.PDF, []byte("Other")) {
		t.Fatalf("PDF of the old data kept for the new ones: %s", rc.PDF)
	}

	// A failed generation keeps nothing
	p.SetReviewedContract(attempt, ContractForm{OrganizationName: "Third"}, false)
	if _, err := p.ReviewedContractPDF(attempt, func(ContractForm, bool) ([]byte, error) { return nil, errors.New("boom") }); err == nil {
		t.Fatalf("generation error not returned")
	}
	if rc, err := p.ReviewedContractPDF(attempt, generate); err != nil || !bytes.Contains(rc.PDF, []byte("Third")) {
		t.Fatalf("no PDF after a failed generation: %v", err)
	}
}
