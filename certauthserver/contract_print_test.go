package certauth

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alastria/isbe-onboarding/internal/html"
	"github.com/alastria/isbe-onboarding/internal/models"
	"github.com/gofiber/fiber/v2"
)

// The page of the contract acceptance sends its form once (ISBECORE-633): the "Accept and sign"
// button is disabled before the form is submitted, so a double click does not send it twice, and
// it is enabled again whenever the page is shown again (also outside the browser cache: Firefox
// restores the disabled state on a reload). The form data is not written to the browser console.
func TestContractPrintSendsTheFormOnce(t *testing.T) {
	htmlRender, err := html.NewRendererFiber(false, viewsfs, templateDirectory, templateExtension)
	if err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	app.Get("/:template", func(c *fiber.Ctx) error {
		return htmlRender.Render(c, c.Params("template"), fiber.Map{
			"authCode":   "code",
			"formData":   models.ContractForm{},
			"postAction": contractAcceptedEndpoint,
		})
	})

	for _, template := range []string{"contract_print", "contract_print_en"} {
		t.Run(template, func(t *testing.T) {
			resp, err := app.Test(httptest.NewRequest("GET", "/"+template, nil))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			page := string(body)
			if resp.StatusCode != fiber.StatusOK {
				t.Fatalf("status %d: %.300s", resp.StatusCode, page)
			}

			handler := between(t, page, "$('#generate-button').on('click'", "});")
			disable := strings.Index(handler, ".prop('disabled', true)")
			submit := strings.Index(handler, `document.forms["contract_form"].submit()`)
			if disable < 0 || submit < 0 || disable > submit {
				t.Errorf("the button is not disabled before the form is sent:\n%s", handler)
			}

			restore := between(t, page, "window.addEventListener('pageshow'", "});")
			if strings.Contains(restore, "persisted") || !strings.Contains(restore, ".prop('disabled', false)") {
				t.Errorf("the button is not enabled again when the page is restored:\n%s", restore)
			}

			for _, leak := range []string{"debugger", "console.log"} {
				if strings.Contains(page, leak) {
					t.Errorf("the page contains %q", leak)
				}
			}
		})
	}
}

// between returns the text of s from start to the first end after it.
func between(t *testing.T, s, start, end string) string {
	t.Helper()
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatalf("%q not found", start)
	}
	j := strings.Index(s[i:], end)
	if j < 0 {
		t.Fatalf("%q not found after %q", end, start)
	}
	return s[i : i+j+len(end)]
}
