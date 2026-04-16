package main

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

const (
	loginPageTitle    = "\u6a21\u62df\u767b\u5f55"
	protocolLabel     = "\u5f53\u524d\u8ba4\u8bc1\u534f\u8bae\uff1a"
	loginButtonText   = "\u767b\u5f55"
	confirmLoginValue = "1"
)

var (
	inputTagPattern    = regexp.MustCompile(`<input\b[^>]*>`)
	loginButtonPattern = regexp.MustCompile("(?s)<button\\b[^>]*>\\s*" + loginButtonText + "\\s*</button>")
)

func TestBuildRouterExposesSAMLMetadata(t *testing.T) {
	t.Parallel()

	router, err := buildRouter()
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saml/metadata", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "EntityDescriptor") {
		t.Fatalf("metadata response does not contain EntityDescriptor: %s", rr.Body.String())
	}
}

func TestBuildRouterShowsOAuth2LoginPageBeforeConfirm(t *testing.T) {
	t.Parallel()

	router, err := buildRouter()
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth2/sso?client_id=test-client&response_type=code&redirect_uri=http://localhost/callback&state=test-state", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	assertContainsLoginPage(t, rr.Body.String(), "OAuth2")
}

func TestBuildRouterShowsCASLoginPageBeforeConfirm(t *testing.T) {
	t.Parallel()

	router, err := buildRouter()
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/cas/login?service=http://localhost/serviceValidate", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	assertContainsLoginPage(t, rr.Body.String(), "CAS")
}

func TestBuildRouterShowsSAMLLoginPageBeforeConfirm(t *testing.T) {
	t.Parallel()

	router, err := buildRouter()
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saml/sso", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	assertContainsLoginPage(t, rr.Body.String(), "SAML")
}

func assertContainsLoginPage(t *testing.T, body string, protocol string) {
	t.Helper()

	if !strings.Contains(body, loginPageTitle) {
		t.Fatalf("login page does not contain title: %s", body)
	}
	if !strings.Contains(body, protocolLabel+protocol) {
		t.Fatalf("login page does not contain protocol text %q: %s", protocolLabel+protocol, body)
	}
	if !strings.Contains(body, "<form") {
		t.Fatalf("login page does not contain form: %s", body)
	}
	if !loginButtonPattern.MatchString(body) {
		t.Fatalf("login page does not contain login button: %s", body)
	}
	if !containsConfirmLoginHiddenInput(body) {
		t.Fatalf("login page does not contain confirm_login hidden input with value %q: %s", confirmLoginValue, body)
	}
}

func containsConfirmLoginHiddenInput(body string) bool {
	for _, tag := range inputTagPattern.FindAllString(body, -1) {
		if strings.Contains(tag, `type="hidden"`) &&
			strings.Contains(tag, `name="confirm_login"`) &&
			strings.Contains(tag, `value="`+confirmLoginValue+`"`) {
			return true
		}
	}

	return false
}
