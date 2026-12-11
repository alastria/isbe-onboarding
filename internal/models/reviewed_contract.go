package models

import "errors"

// ErrNoReviewedContract is returned when the current attempt has no reviewed contract, or it
// changed while its PDF was being generated.
var ErrNoReviewedContract = errors.New("the contract has not been reviewed")

// ReviewedContract is the contract that the representative reviewed in an attempt (ISBEMAIN-115):
// the data of the form, already completed and checked by the server, its language and, once it is
// generated, its PDF. The PDF shown in the preview is the one that is timestamped and archived when
// the contract is accepted, and it is never stored anywhere else before that.
type ReviewedContract struct {
	Form      ContractForm
	IsEnglish bool
	PDF       []byte
}

// SetReviewedContract records the contract reviewed in the attempt. If it has the same data and
// language as the one already reviewed, its PDF is kept. It does nothing if a new attempt started
// meanwhile.
func (a *AuthProcess) SetReviewedContract(attempt uint64, form ContractForm, isEnglish bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if attempt != a.attempt {
		return false
	}
	if a.reviewed != nil && a.reviewed.Form == form && a.reviewed.IsEnglish == isEnglish {
		return true
	}
	a.reviewed = &ReviewedContract{Form: form, IsEnglish: isEnglish}
	return true
}

// ReviewedContractPDF returns the contract reviewed in the attempt with its PDF. The PDF is
// generated with generate only the first time: the next calls, and the acceptance, get the same
// bytes. It fails with ErrNoReviewedContract if the attempt has no reviewed contract, or if it
// changed while the PDF was being generated.
func (a *AuthProcess) ReviewedContractPDF(attempt uint64, generate func(form ContractForm, isEnglish bool) ([]byte, error)) (ReviewedContract, error) {
	a.generating.Lock()
	defer a.generating.Unlock()

	a.mu.Lock()
	if attempt != a.attempt || a.reviewed == nil {
		a.mu.Unlock()
		return ReviewedContract{}, ErrNoReviewedContract
	}
	reviewed := a.reviewed
	rc := *reviewed
	a.mu.Unlock()

	if rc.PDF != nil {
		return rc, nil
	}
	pdf, err := generate(rc.Form, rc.IsEnglish)
	if err != nil {
		return ReviewedContract{}, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if attempt != a.attempt || a.reviewed != reviewed {
		return ReviewedContract{}, ErrNoReviewedContract
	}
	reviewed.PDF = pdf
	rc.PDF = pdf
	return rc, nil
}
