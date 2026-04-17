package main

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	loginPageTitle    = "\u6a21\u62df\u767b\u5f55"
	protocolLabel     = "\u5f53\u524d\u8ba4\u8bc1\u534f\u8bae\uff1a"
	loginButtonText   = "\u767b\u5f55"
	confirmLoginValue = "1"
)

var (
	formTagPattern     = regexp.MustCompile(`(?s)<form\b[^>]*>`)
	inputTagPattern    = regexp.MustCompile(`<input\b[^>]*>`)
	loginButtonPattern = regexp.MustCompile("(?s)<button\\b[^>]*>\\s*" + loginButtonText + "\\s*</button>")
)

func testAppConfig() appConfig {
	return appConfig{
		SAML: samlConfig{
			PublicBaseURL: "http://localhost:8080",
		},
	}
}

func TestLoadConfigReadsSAMLPublicBaseURL(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	configBody := "saml:\n  public_base_url: https://idp.example.com\n"
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		t.Fatalf("loadConfig() error = %v", err)
	}

	if cfg.SAML.PublicBaseURL != "https://idp.example.com" {
		t.Fatalf("unexpected public base url: got %q want %q", cfg.SAML.PublicBaseURL, "https://idp.example.com")
	}
}

func TestLoadConfigRejectsMissingSAMLPublicBaseURL(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("saml: {}\n"), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	_, err := loadConfig(configPath)
	if err == nil {
		t.Fatal("expected error for missing public base url")
	}
}

func TestBuildRouterUsesConfiguredSAMLPublicBaseURL(t *testing.T) {
	t.Parallel()

	cfg := appConfig{
		SAML: samlConfig{
			PublicBaseURL: "https://idp.example.com",
		},
	}

	router, err := buildRouter(cfg)
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saml/metadata", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "https://idp.example.com/saml/metadata") {
		t.Fatalf("metadata response does not contain configured entity id: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "https://idp.example.com/saml/sso") {
		t.Fatalf("metadata response does not contain configured sso url: %s", rr.Body.String())
	}
}

func TestBuildRouterExposesSAMLMetadata(t *testing.T) {
	t.Parallel()

	router, err := buildRouter(testAppConfig())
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

	router, err := buildRouter(testAppConfig())
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth2/sso?client_id=test-client&response_type=code&redirect_uri=http://localhost/callback&state=test-state", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	assertContainsLoginPage(t, rr.Body.String(), "OAuth2", "/oauth2/sso", url.Values{
		"client_id":     {"test-client"},
		"response_type": {"code"},
		"redirect_uri":  {"http://localhost/callback"},
		"state":         {"test-state"},
	})
}

func TestBuildRouterShowsCASLoginPageBeforeConfirm(t *testing.T) {
	t.Parallel()

	router, err := buildRouter(testAppConfig())
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/cas/login?service=http://localhost/serviceValidate", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	assertContainsLoginPage(t, rr.Body.String(), "CAS", "/cas/login", url.Values{
		"service": {"http://localhost/serviceValidate"},
	})
}

func TestBuildRouterShowsSAMLLoginPageBeforeConfirm(t *testing.T) {
	t.Parallel()

	router, err := buildRouter(testAppConfig())
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saml/sso?SAMLRequest=opaque-request&RelayState=relay-123", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	assertContainsLoginPage(t, rr.Body.String(), "SAML", "/saml/sso", url.Values{
		"SAMLRequest": {"opaque-request"},
		"RelayState":  {"relay-123"},
	})
}

func TestBuildRouterKeepsOAuth2FlowAfterConfirm(t *testing.T) {
	t.Parallel()

	router, err := buildRouter(testAppConfig())
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth2/sso?client_id=test-client&response_type=code&redirect_uri=http://localhost/callback&state=test-state&confirm_login=1", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusFound {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusFound, rr.Body.String())
	}

	location := rr.Header().Get("Location")
	if !strings.Contains(location, "code=1234567890") {
		t.Fatalf("oauth2 redirect does not contain code: %s", location)
	}
	if !strings.Contains(location, "state=test-state") {
		t.Fatalf("oauth2 redirect does not preserve state: %s", location)
	}
}

func TestBuildRouterKeepsCASFlowAfterConfirm(t *testing.T) {
	t.Parallel()

	router, err := buildRouter(testAppConfig())
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/cas/login?service=http://localhost/serviceValidate&confirm_login=1", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusFound {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusFound, rr.Body.String())
	}
	if !strings.Contains(rr.Header().Get("Location"), "ticket=1234567890") {
		t.Fatalf("cas redirect does not contain ticket: %s", rr.Header().Get("Location"))
	}
}

func TestBuildRouterKeepsSAMLFlowAfterConfirm(t *testing.T) {
	t.Parallel()

	router, err := buildRouter(testAppConfig())
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	samlRequest := buildRedirectEncodedAuthnRequest(
		t,
		"req-router-123",
		"http://sp.example.com/acs",
		"http://localhost:8080/saml/sso",
	)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(
		http.MethodGet,
		"/saml/sso?SAMLRequest="+url.QueryEscape(samlRequest)+"&RelayState=relay-router-123&confirm_login=1",
		nil,
	)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "SAMLResponse") {
		t.Fatalf("saml response does not contain SAMLResponse field: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `name="RelayState" value="relay-router-123"`) {
		t.Fatalf("saml response does not preserve RelayState: %s", rr.Body.String())
	}
}

func assertContainsLoginPage(t *testing.T, body string, protocol string, actionPath string, params url.Values) {
	t.Helper()

	if !strings.Contains(body, loginPageTitle) {
		t.Fatalf("login page does not contain title: %s", body)
	}
	if !strings.Contains(body, protocolLabel+protocol) {
		t.Fatalf("login page does not contain protocol text %q: %s", protocolLabel+protocol, body)
	}
	formTag := extractFormTag(t, body)
	if got := extractAttributeValue(t, formTag, "action"); got != actionPath {
		t.Fatalf("login page form action mismatch: got %q want %q body=%s", got, actionPath, body)
	}
	if got := strings.ToLower(extractAttributeValue(t, formTag, "method")); got != strings.ToLower(http.MethodGet) {
		t.Fatalf("login page form method mismatch: got %q want %q body=%s", got, strings.ToLower(http.MethodGet), body)
	}
	if !loginButtonPattern.MatchString(body) {
		t.Fatalf("login page does not contain login button: %s", body)
	}
	if got := extractHiddenInputValue(t, body, "confirm_login"); got != confirmLoginValue {
		t.Fatalf("login page confirm_login mismatch: got %q want %q body=%s", got, confirmLoginValue, body)
	}
	for key, values := range params {
		for _, value := range values {
			if got := extractHiddenInputValue(t, body, key); got != value {
				t.Fatalf("login page hidden input mismatch for %q: got %q want %q body=%s", key, got, value, body)
			}
		}
	}
}

func extractFormTag(t *testing.T, body string) string {
	t.Helper()

	tag := formTagPattern.FindString(body)
	if tag == "" {
		t.Fatalf("login page does not contain form: %s", body)
	}
	return tag
}

func extractHiddenInputValue(t *testing.T, body string, name string) string {
	t.Helper()

	for _, tag := range inputTagPattern.FindAllString(body, -1) {
		if strings.ToLower(extractAttributeValue(t, tag, "type")) != "hidden" {
			continue
		}
		if extractAttributeValue(t, tag, "name") == name {
			return extractAttributeValue(t, tag, "value")
		}
	}

	t.Fatalf("could not find hidden input %q in html: %s", name, body)
	return ""
}

func extractAttributeValue(t *testing.T, tag string, attr string) string {
	t.Helper()

	pattern := regexp.MustCompile(attr + `="([^"]*)"`)
	matches := pattern.FindStringSubmatch(tag)
	if len(matches) != 2 {
		t.Fatalf("could not find attribute %q in tag %s", attr, tag)
	}
	return html.UnescapeString(matches[1])
}

func buildRedirectEncodedAuthnRequest(t *testing.T, requestID, acsURL, destination string) string {
	t.Helper()

	xmlPayload := fmt.Sprintf(
		`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s" Destination="%s" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="%s"><saml:Issuer>http://sp.example.com/metadata</saml:Issuer></samlp:AuthnRequest>`,
		requestID,
		time.Now().UTC().Format(time.RFC3339),
		destination,
		acsURL,
	)

	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("flate.NewWriter() error = %v", err)
	}
	if _, err := writer.Write([]byte(xmlPayload)); err != nil {
		t.Fatalf("writer.Write() error = %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("writer.Close() error = %v", err)
	}

	return base64.StdEncoding.EncodeToString(compressed.Bytes())
}
