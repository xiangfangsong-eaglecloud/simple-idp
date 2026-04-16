# Simple IdP SAML Mock Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add a fixed-user, no-login-page, SP-initiated SAML IdP mock to `simple-idp` so `yunshu-idp` can import metadata and complete a basic SAML round-trip.

**Architecture:** Keep protocol logic out of `main.go` by adding an internal SAML mock service package. The service owns certificate loading, metadata generation, AuthnRequest parsing, response construction, and HTML form POST-back behavior. `main.go` only wires routes and starts Gin.

**Tech Stack:** Go 1.24, Gin, a SAML library for request/response handling, standard `net/http/httptest`, repository-stored dev certificate and key.

---

### Task 1: Add the SAML service skeleton and route wiring

**Files:**
- Create: `internal/samlmock/service.go`
- Create: `internal/samlmock/service_test.go`
- Modify: `main.go`

**Step 1: Write the failing test**

```go
func TestMetadataHandlerReturnsEntityID(t *testing.T) {
    svc, err := NewService(Config{
        EntityID:     "http://localhost:8080/saml/metadata",
        SSOURL:       "http://localhost:8080/saml/sso",
        CertificatePath: "testdata/saml/idp.crt",
        PrivateKeyPath:  "testdata/saml/idp.key",
    })
    require.NoError(t, err)

    rr := httptest.NewRecorder()
    req := httptest.NewRequest(http.MethodGet, "/saml/metadata", nil)

    svc.MetadataHandler(rr, req)

    require.Equal(t, http.StatusOK, rr.Code)
    require.Contains(t, rr.Body.String(), "EntityDescriptor")
    require.Contains(t, rr.Body.String(), "http://localhost:8080/saml/sso")
}
```

**Step 2: Run test to verify it fails**

Run: `go test ./internal/samlmock -run TestMetadataHandlerReturnsEntityID`
Expected: FAIL because `NewService` and `MetadataHandler` do not exist yet.

**Step 3: Write minimal implementation**

```go
type Config struct {
    EntityID        string
    SSOURL          string
    CertificatePath string
    PrivateKeyPath  string
}

type Service struct {
    cfg Config
}

func NewService(cfg Config) (*Service, error) {
    return &Service{cfg: cfg}, nil
}

func (s *Service) MetadataHandler(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/samlmetadata+xml")
    _, _ = w.Write([]byte("<EntityDescriptor></EntityDescriptor>"))
}
```

Also wire placeholder routes in `main.go`:

```go
samlSvc, err := samlmock.NewService(...)
if err != nil { panic(err) }

saml := r.Group("/saml")
{
    saml.GET("/metadata", gin.WrapF(samlSvc.MetadataHandler))
    saml.GET("/sso", gin.WrapF(samlSvc.SSOHandler))
}
```

**Step 4: Run test to verify it passes**

Run: `go test ./internal/samlmock -run TestMetadataHandlerReturnsEntityID`
Expected: PASS with the placeholder metadata.

**Step 5: Commit**

```bash
git add main.go internal/samlmock/service.go internal/samlmock/service_test.go
git commit -m "feat: add saml mock service skeleton"
```

### Task 2: Add stable dev certificate loading

**Files:**
- Create: `testdata/saml/idp.crt`
- Create: `testdata/saml/idp.key`
- Modify: `internal/samlmock/service.go`
- Modify: `internal/samlmock/service_test.go`

**Step 1: Write the failing test**

```go
func TestNewServiceFailsWhenKeyPairMissing(t *testing.T) {
    _, err := NewService(Config{
        EntityID:        "http://localhost:8080/saml/metadata",
        SSOURL:          "http://localhost:8080/saml/sso",
        CertificatePath: "testdata/saml/missing.crt",
        PrivateKeyPath:  "testdata/saml/missing.key",
    })

    require.Error(t, err)
}
```

**Step 2: Run test to verify it fails**

Run: `go test ./internal/samlmock -run TestNewServiceFailsWhenKeyPairMissing`
Expected: FAIL because service construction does not validate certificate files yet.

**Step 3: Write minimal implementation**

```go
func NewService(cfg Config) (*Service, error) {
    certPEM, err := os.ReadFile(cfg.CertificatePath)
    if err != nil {
        return nil, err
    }
    keyPEM, err := os.ReadFile(cfg.PrivateKeyPath)
    if err != nil {
        return nil, err
    }
    cert, err := tls.X509KeyPair(certPEM, keyPEM)
    if err != nil {
        return nil, err
    }
    return &Service{cfg: cfg, cert: cert}, nil
}
```

Store a stable development key pair in `testdata/saml/`.

**Step 4: Run test to verify it passes**

Run: `go test ./internal/samlmock -run TestNewServiceFailsWhenKeyPairMissing`
Expected: PASS.

**Step 5: Commit**

```bash
git add testdata/saml/idp.crt testdata/saml/idp.key internal/samlmock/service.go internal/samlmock/service_test.go
git commit -m "feat: load stable saml mock key pair"
```

### Task 3: Replace placeholder metadata with real IdP metadata

**Files:**
- Modify: `internal/samlmock/service.go`
- Modify: `internal/samlmock/service_test.go`

**Step 1: Write the failing test**

```go
func TestMetadataHandlerIncludesExpectedFields(t *testing.T) {
    svc := newTestService(t)

    rr := httptest.NewRecorder()
    req := httptest.NewRequest(http.MethodGet, "/saml/metadata", nil)

    svc.MetadataHandler(rr, req)

    require.Equal(t, http.StatusOK, rr.Code)
    require.Contains(t, rr.Body.String(), "SingleSignOnService")
    require.Contains(t, rr.Body.String(), "HTTP-Redirect")
    require.Contains(t, rr.Body.String(), svc.cfg.EntityID)
    require.Contains(t, rr.Body.String(), "X509Certificate")
}
```

**Step 2: Run test to verify it fails**

Run: `go test ./internal/samlmock -run TestMetadataHandlerIncludesExpectedFields`
Expected: FAIL because metadata is still placeholder XML.

**Step 3: Write minimal implementation**

Build metadata from the loaded certificate and configured endpoints using the chosen SAML package, then serialize valid XML:

```go
func (s *Service) MetadataHandler(w http.ResponseWriter, r *http.Request) {
    metadata, err := s.BuildMetadata()
    if err != nil {
        http.Error(w, "failed to build metadata", http.StatusInternalServerError)
        return
    }
    w.Header().Set("Content-Type", "application/samlmetadata+xml")
    _, _ = w.Write(metadata)
}
```

**Step 4: Run test to verify it passes**

Run: `go test ./internal/samlmock -run TestMetadataHandlerIncludesExpectedFields`
Expected: PASS.

**Step 5: Commit**

```bash
git add internal/samlmock/service.go internal/samlmock/service_test.go
git commit -m "feat: publish saml metadata endpoint"
```

### Task 4: Parse inbound AuthnRequest and validate bad input

**Files:**
- Modify: `internal/samlmock/service.go`
- Modify: `internal/samlmock/service_test.go`

**Step 1: Write the failing test**

```go
func TestSSOHandlerRejectsMissingSAMLRequest(t *testing.T) {
    svc := newTestService(t)

    rr := httptest.NewRecorder()
    req := httptest.NewRequest(http.MethodGet, "/saml/sso", nil)

    svc.SSOHandler(rr, req)

    require.Equal(t, http.StatusBadRequest, rr.Code)
    require.Contains(t, rr.Body.String(), "missing SAMLRequest")
}
```

**Step 2: Run test to verify it fails**

Run: `go test ./internal/samlmock -run TestSSOHandlerRejectsMissingSAMLRequest`
Expected: FAIL because `SSOHandler` does not validate input yet.

**Step 3: Write minimal implementation**

```go
func (s *Service) SSOHandler(w http.ResponseWriter, r *http.Request) {
    raw := r.URL.Query().Get("SAMLRequest")
    if raw == "" {
        http.Error(w, "missing SAMLRequest", http.StatusBadRequest)
        return
    }
    // next tasks decode, inflate, and parse the request
}
```

Add helper functions for:

- base64 decode
- DEFLATE inflate for redirect binding
- request XML parsing

**Step 4: Run test to verify it passes**

Run: `go test ./internal/samlmock -run TestSSOHandlerRejectsMissingSAMLRequest`
Expected: PASS.

**Step 5: Commit**

```bash
git add internal/samlmock/service.go internal/samlmock/service_test.go
git commit -m "feat: validate inbound saml requests"
```

### Task 5: Return a fixed-user signed SAMLResponse

**Files:**
- Modify: `internal/samlmock/service.go`
- Modify: `internal/samlmock/service_test.go`

**Step 1: Write the failing test**

```go
func TestSSOHandlerReturnsPostBackFormWithRelayState(t *testing.T) {
    svc := newTestService(t)
    samlRequest := buildRedirectEncodedAuthnRequest(t, "req-123", "http://sp.example.com/acs")

    rr := httptest.NewRecorder()
    req := httptest.NewRequest(
        http.MethodGet,
        "/saml/sso?SAMLRequest="+url.QueryEscape(samlRequest)+"&RelayState="+url.QueryEscape("relay-123"),
        nil,
    )

    svc.SSOHandler(rr, req)

    require.Equal(t, http.StatusOK, rr.Code)
    require.Contains(t, rr.Body.String(), "SAMLResponse")
    require.Contains(t, rr.Body.String(), "RelayState")
    require.Contains(t, rr.Body.String(), "relay-123")
    require.Contains(t, rr.Body.String(), "http://sp.example.com/acs")
}
```

**Step 2: Run test to verify it fails**

Run: `go test ./internal/samlmock -run TestSSOHandlerReturnsPostBackFormWithRelayState`
Expected: FAIL because the handler does not yet generate a response.

**Step 3: Write minimal implementation**

Implement response generation that:

- reads request ID and ACS URL from the parsed `AuthnRequest`
- creates a fixed `NameID`
- adds fixed user attributes:

```go
var defaultUser = User{
    NameID:   "mock-user",
    UserID:   "mock-user",
    UserName: "Mock User",
    Email:    "mock.user@example.com",
    Mobile:   "13800138000",
}
```

- sets `InResponseTo`, `Destination`, success status, issue timestamps, and validity window
- signs the response with the dev key
- base64 encodes the XML
- returns an HTML form:

```html
<form method="post" action="http://sp.example.com/acs">
  <input type="hidden" name="SAMLResponse" value="..." />
  <input type="hidden" name="RelayState" value="relay-123" />
</form>
<script>document.forms[0].submit()</script>
```

**Step 4: Run test to verify it passes**

Run: `go test ./internal/samlmock -run TestSSOHandlerReturnsPostBackFormWithRelayState`
Expected: PASS.

**Step 5: Commit**

```bash
git add internal/samlmock/service.go internal/samlmock/service_test.go
git commit -m "feat: return signed saml response for mock user"
```

### Task 6: Add response-level verification tests

**Files:**
- Modify: `internal/samlmock/service_test.go`

**Step 1: Write the failing test**

```go
func TestGeneratedResponseContainsExpectedAssertionFields(t *testing.T) {
    svc := newTestService(t)
    samlRequest := buildRedirectEncodedAuthnRequest(t, "req-456", "http://sp.example.com/acs")

    responseHTML := performSSORequest(t, svc, samlRequest, "relay-456")
    samlResponse := extractHiddenInput(t, responseHTML, "SAMLResponse")
    xmlBytes := decodeBase64(t, samlResponse)

    require.Contains(t, string(xmlBytes), "req-456")
    require.Contains(t, string(xmlBytes), "mock-user")
    require.Contains(t, string(xmlBytes), "Mock User")
    require.Contains(t, string(xmlBytes), "mock.user@example.com")
    require.Contains(t, string(xmlBytes), "13800138000")
}
```

**Step 2: Run test to verify it fails**

Run: `go test ./internal/samlmock -run TestGeneratedResponseContainsExpectedAssertionFields`
Expected: FAIL until the response includes all required fields.

**Step 3: Write minimal implementation**

Fill in any missing response fields and attribute statements so the XML contains the expected assertion content.

**Step 4: Run test to verify it passes**

Run: `go test ./internal/samlmock -run TestGeneratedResponseContainsExpectedAssertionFields`
Expected: PASS.

**Step 5: Commit**

```bash
git add internal/samlmock/service_test.go internal/samlmock/service.go
git commit -m "test: cover generated saml assertion contents"
```

### Task 7: Verify the whole repository and add usage notes

**Files:**
- Modify: `main.go`
- Optionally modify: `README.md`

**Step 1: Write the failing test**

If a repository-level integration test is practical, add one that spins up the Gin router and exercises `/saml/metadata`.

```go
func TestRouterExposesSAMLMetadataRoute(t *testing.T) {
    router := buildRouterForTest(t)
    rr := httptest.NewRecorder()
    req := httptest.NewRequest(http.MethodGet, "/saml/metadata", nil)

    router.ServeHTTP(rr, req)

    require.Equal(t, http.StatusOK, rr.Code)
}
```

**Step 2: Run test to verify it fails**

Run: `go test ./...`
Expected: FAIL until route wiring and service initialization are complete.

**Step 3: Write minimal implementation**

- finalize route wiring
- ensure startup config uses the local certificate paths
- add brief usage comments or README notes if needed

**Step 4: Run test to verify it passes**

Run: `go test ./...`
Expected: PASS for the whole repository.

**Step 5: Commit**

```bash
git add main.go internal/samlmock/service.go internal/samlmock/service_test.go testdata/saml/idp.crt testdata/saml/idp.key README.md
git commit -m "feat: add minimal saml mock idp"
```
