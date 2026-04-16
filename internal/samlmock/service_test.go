package samlmock

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
)

func TestMetadataHandlerReturnsEntityIDAndSSOURL(t *testing.T) {
	t.Parallel()

	svc := newTestService(t)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saml/metadata", nil)

	svc.MetadataHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d", rr.Code, http.StatusOK)
	}
	if !strings.Contains(rr.Body.String(), "EntityDescriptor") {
		t.Fatalf("metadata response does not contain EntityDescriptor: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "http://localhost:8080/saml/sso") {
		t.Fatalf("metadata response does not contain SSO URL: %s", rr.Body.String())
	}
}

func TestSSOHandlerRejectsMissingSAMLRequest(t *testing.T) {
	t.Parallel()

	svc := newTestService(t)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saml/sso", nil)

	svc.SSOHandler(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("unexpected status: got %d want %d", rr.Code, http.StatusBadRequest)
	}
	if !strings.Contains(rr.Body.String(), "missing SAMLRequest") {
		t.Fatalf("unexpected body: %s", rr.Body.String())
	}
}

func TestMetadataHandlerIncludesRedirectBindingAndCertificate(t *testing.T) {
	t.Parallel()

	svc := newTestService(t)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saml/metadata", nil)

	svc.MetadataHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d", rr.Code, http.StatusOK)
	}
	if !strings.Contains(rr.Body.String(), "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect") {
		t.Fatalf("metadata response does not contain redirect binding: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "X509Certificate") {
		t.Fatalf("metadata response does not contain certificate: %s", rr.Body.String())
	}
}

func TestSSOHandlerReturnsPostFormWithRelayState(t *testing.T) {
	t.Parallel()

	svc := newTestService(t)
	samlRequest := buildRedirectEncodedAuthnRequest(t, "req-123", "http://sp.example.com/acs", svc.cfg.SSOURL)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(
		http.MethodGet,
		"/saml/sso?SAMLRequest="+url.QueryEscape(samlRequest)+"&RelayState=relay-123",
		nil,
	)

	svc.SSOHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "<form") {
		t.Fatalf("response does not contain form: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `action="http://sp.example.com/acs"`) {
		t.Fatalf("response does not post to ACS endpoint: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `name="RelayState" value="relay-123"`) {
		t.Fatalf("response does not preserve relay state: %s", rr.Body.String())
	}

	samlResponse := extractInputValue(t, rr.Body.String(), "SAMLResponse")
	decodedResponse := decodeBase64String(t, samlResponse)
	if !strings.Contains(decodedResponse, `InResponseTo="req-123"`) {
		t.Fatalf("response does not contain request correlation: %s", decodedResponse)
	}
	if !strings.Contains(decodedResponse, `Destination="http://sp.example.com/acs"`) {
		t.Fatalf("response does not contain ACS destination: %s", decodedResponse)
	}
	if !strings.Contains(decodedResponse, "mock-user") {
		t.Fatalf("response does not contain mock user identity: %s", decodedResponse)
	}
}

func TestGeneratedResponseParsesWithCrewjamServiceProvider(t *testing.T) {
	t.Parallel()

	svc := newTestService(t)
	samlRequest := buildRedirectEncodedAuthnRequest(t, "req-parse-123", "http://sp.example.com/acs", svc.cfg.SSOURL)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(
		http.MethodGet,
		"/saml/sso?SAMLRequest="+url.QueryEscape(samlRequest)+"&RelayState=relay-parse-123",
		nil,
	)

	svc.SSOHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	spRootURL, err := url.Parse("http://sp.example.com")
	if err != nil {
		t.Fatalf("url.Parse(root) error = %v", err)
	}
	acsURL, err := url.Parse("http://sp.example.com/acs")
	if err != nil {
		t.Fatalf("url.Parse(acs) error = %v", err)
	}

	sp := samlsp.DefaultServiceProvider(samlsp.Options{
		URL:               *spRootURL,
		EntityID:          "http://sp.example.com/metadata",
		IDPMetadata:       svc.idp.Metadata(),
		AllowIDPInitiated: true,
	})
	sp.AcsURL = *acsURL

	form := url.Values{}
	form.Set("SAMLResponse", html.UnescapeString(extractInputValue(t, rr.Body.String(), "SAMLResponse")))
	form.Set("RelayState", "relay-parse-123")

	parseReq := httptest.NewRequest(http.MethodPost, "http://sp.example.com/acs", strings.NewReader(form.Encode()))
	parseReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := parseReq.ParseForm(); err != nil {
		t.Fatalf("ParseForm() error = %v", err)
	}

	assertion, err := sp.ParseResponse(parseReq, nil)
	if err != nil {
		if parseErr, ok := err.(*saml.InvalidResponseError); ok {
			t.Fatalf("ParseResponse() error = %v private=%v", err, parseErr.PrivateErr)
		}
		t.Fatalf("ParseResponse() error = %v", err)
	}
	if assertion == nil {
		t.Fatal("ParseResponse() returned nil assertion")
	}
	if len(assertion.AttributeStatements) == 0 {
		t.Fatalf("assertion has no attribute statements: %+v", assertion)
	}
}

func newTestService(t *testing.T) *Service {
	t.Helper()

	certPath, keyPath := writeTestKeyPair(t)
	svc, err := NewService(Config{
		EntityID:        "http://localhost:8080/saml/metadata",
		SSOURL:          "http://localhost:8080/saml/sso",
		CertificatePath: certPath,
		PrivateKeyPath:  keyPath,
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return svc
}

func writeTestKeyPair(t *testing.T) (string, string) {
	t.Helper()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "test-idp.crt")
	keyPath := filepath.Join(dir, "test-idp.key")

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "simple-idp-test",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error = %v", err)
	}

	certFile, err := os.Create(certPath)
	if err != nil {
		t.Fatalf("os.Create(%q) error = %v", certPath, err)
	}
	defer certFile.Close()

	if err := pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatalf("pem.Encode(cert) error = %v", err)
	}

	keyBytes := x509.MarshalPKCS1PrivateKey(priv)
	keyFile, err := os.Create(keyPath)
	if err != nil {
		t.Fatalf("os.Create(%q) error = %v", keyPath, err)
	}
	defer keyFile.Close()

	if err := pem.Encode(keyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyBytes}); err != nil {
		t.Fatalf("pem.Encode(key) error = %v", err)
	}

	return certPath, keyPath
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

func extractInputValue(t *testing.T, html, name string) string {
	t.Helper()

	marker := fmt.Sprintf(`name="%s" value="`, name)
	start := strings.Index(html, marker)
	if start < 0 {
		t.Fatalf("could not find input %q in html: %s", name, html)
	}
	start += len(marker)

	end := strings.Index(html[start:], `"`)
	if end < 0 {
		t.Fatalf("could not find end quote for input %q in html: %s", name, html)
	}

	return html[start : start+end]
}

func decodeBase64String(t *testing.T, value string) string {
	t.Helper()

	decoded, err := base64.StdEncoding.DecodeString(html.UnescapeString(value))
	if err != nil {
		t.Fatalf("base64 decode error = %v", err)
	}
	return string(decoded)
}
