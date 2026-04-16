# Simple IdP Login Page Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add a minimal confirmation login page to the existing OAuth2, CAS, and SAML entry URLs without changing their external paths or breaking the current protocol flows.

**Architecture:** Keep each protocol route on its current path and add one shared helper that decides whether to render the confirmation page or continue the original protocol logic. The helper will preserve all original query parameters and add an internal `confirm_login=1` flag so the second request resumes the existing handler behavior.

**Tech Stack:** Go 1.24, Gin, existing `internal/samlmock` package, `net/http/httptest`, standard library HTML escaping.

---

### Task 1: Add failing tests for the confirmation page on all three protocol entry points

**Files:**
- Modify: `main_test.go`

**Step 1: Write the failing test**

Add tests covering:

```go
func TestOAuth2EntryShowsLoginPageBeforeRedirect(t *testing.T) {
    router, err := buildRouter()
    require.NoError(t, err)

    rr := httptest.NewRecorder()
    req := httptest.NewRequest(
        http.MethodGet,
        "/oauth2/sso?client_id=demo&response_type=code&redirect_uri=http://localhost:9000/callback&state=abc",
        nil,
    )

    router.ServeHTTP(rr, req)

    require.Equal(t, http.StatusOK, rr.Code)
    require.Contains(t, rr.Body.String(), "模拟登录")
    require.Contains(t, rr.Body.String(), "当前认证协议：OAuth2")
    require.Contains(t, rr.Body.String(), `name="confirm_login" value="1"`)
}
```

Repeat the same structure for:

- `/cas/login` -> `当前认证协议：CAS`
- `/saml/sso` -> `当前认证协议：SAML`

**Step 2: Run test to verify it fails**

Run: `go test . -run "TestOAuth2EntryShowsLoginPageBeforeRedirect|TestCASEntryShowsLoginPageBeforeRedirect|TestSAMLEntryShowsLoginPageBeforeRedirect"`

Expected: FAIL because the routes still immediately continue the protocol flow.

**Step 3: Write minimal implementation**

Do not implement the full helper yet. Only add the smallest placeholder needed after the tests are written.

**Step 4: Run test to verify it passes**

Run the same command.

Expected: PASS for the new login-page-first behavior.

**Step 5: Commit**

```bash
git add main_test.go main.go
git commit -m "test: cover login page rendering for protocol entry routes"
```

### Task 2: Extract a shared login page helper and wire it into OAuth2 and CAS

**Files:**
- Modify: `main.go`
- Optionally create: `internal/loginpage/page.go`
- Optionally create: `internal/loginpage/page_test.go`

**Step 1: Write the failing test**

Add a helper-level or router-level test that verifies the generated page preserves original query parameters as hidden inputs:

```go
func TestLoginPagePreservesOAuth2QueryParams(t *testing.T) {
    router, err := buildRouter()
    require.NoError(t, err)

    rr := httptest.NewRecorder()
    req := httptest.NewRequest(
        http.MethodGet,
        "/oauth2/sso?client_id=demo&response_type=code&redirect_uri=http://localhost:9000/callback&state=abc",
        nil,
    )

    router.ServeHTTP(rr, req)

    body := rr.Body.String()
    require.Contains(t, body, `name="client_id" value="demo"`)
    require.Contains(t, body, `name="response_type" value="code"`)
    require.Contains(t, body, `name="redirect_uri" value="http://localhost:9000/callback"`)
    require.Contains(t, body, `name="state" value="abc"`)
}
```

**Step 2: Run test to verify it fails**

Run: `go test . -run TestLoginPagePreservesOAuth2QueryParams`

Expected: FAIL until the helper renders the hidden inputs.

**Step 3: Write minimal implementation**

Introduce a shared helper with behavior like:

```go
func maybeRenderLoginPage(c *gin.Context, protocol string) bool {
    if c.Query("confirm_login") == "1" {
        return false
    }
    renderLoginPage(c, protocol)
    return true
}
```

And:

```go
func renderLoginPage(c *gin.Context, protocol string) {
    // render a GET form to the current path
    // preserve query params as hidden inputs
    // add confirm_login=1
}
```

Wire it into:

- `sso`
- `casLogin`

before the existing redirect logic.

**Step 4: Run test to verify it passes**

Run: `go test . -run "TestLoginPagePreservesOAuth2QueryParams|TestOAuth2EntryShowsLoginPageBeforeRedirect|TestCASEntryShowsLoginPageBeforeRedirect"`

Expected: PASS.

**Step 5: Commit**

```bash
git add main.go main_test.go internal/loginpage/page.go internal/loginpage/page_test.go
git commit -m "feat: add shared login page helper for oauth2 and cas"
```

### Task 3: Keep original OAuth2 and CAS behavior after confirmation

**Files:**
- Modify: `main_test.go`
- Modify: `main.go`

**Step 1: Write the failing test**

Add router tests proving the original protocol flow still works when `confirm_login=1` is present:

```go
func TestOAuth2EntryRedirectsAfterConfirmation(t *testing.T) {
    router, err := buildRouter()
    require.NoError(t, err)

    rr := httptest.NewRecorder()
    req := httptest.NewRequest(
        http.MethodGet,
        "/oauth2/sso?client_id=demo&response_type=code&redirect_uri=http://localhost:9000/callback&state=abc&confirm_login=1",
        nil,
    )

    router.ServeHTTP(rr, req)

    require.Equal(t, http.StatusFound, rr.Code)
    require.Contains(t, rr.Header().Get("Location"), "code=1234567890")
}
```

Also add:

```go
func TestCASEntryRedirectsAfterConfirmation(t *testing.T)
```

with expected `ticket=1234567890`.

**Step 2: Run test to verify it fails**

Run: `go test . -run "TestOAuth2EntryRedirectsAfterConfirmation|TestCASEntryRedirectsAfterConfirmation"`

Expected: FAIL until the helper cleanly falls through to the old logic.

**Step 3: Write minimal implementation**

Adjust the helper integration so:

- no confirmation -> render page
- confirmed request -> continue old handler logic unchanged

Do not add extra behavior beyond preserving current redirects.

**Step 4: Run test to verify it passes**

Run the same command.

Expected: PASS.

**Step 5: Commit**

```bash
git add main.go main_test.go
git commit -m "feat: preserve oauth2 and cas redirects after login confirmation"
```

### Task 4: Add SAML login page coverage and preserve SAML flow after confirmation

**Files:**
- Modify: `main.go`
- Modify: `internal/samlmock/service.go`
- Modify: `internal/samlmock/service_test.go`
- Modify: `main_test.go`

**Step 1: Write the failing test**

At the router or handler level, add a test for the confirmed SAML path:

```go
func TestSAMLEntryContinuesFlowAfterConfirmation(t *testing.T) {
    svc := newTestService(t)
    samlRequest := buildRedirectEncodedAuthnRequest(t, "req-123", "http://sp.example.com/acs", svc.cfg.SSOURL)

    rr := httptest.NewRecorder()
    req := httptest.NewRequest(
        http.MethodGet,
        "/saml/sso?SAMLRequest="+url.QueryEscape(samlRequest)+"&RelayState=relay-123&confirm_login=1",
        nil,
    )

    svc.SSOHandler(rr, req)

    require.Equal(t, http.StatusOK, rr.Code)
    require.Contains(t, rr.Body.String(), "SAMLResponse")
}
```

If router-level testing is easier, expose the same behavior through `buildRouter`.

**Step 2: Run test to verify it fails**

Run: `go test ./... -run TestSAMLEntryContinuesFlowAfterConfirmation`

Expected: FAIL until the SAML route also uses the confirmation-page gate.

**Step 3: Write minimal implementation**

Apply the same gate to the SAML route. Because SAML currently lives behind `samlService.SSOHandler`, either:

- wrap the handler in `main.go`, or
- add a small exported/helper function that renders the same page before calling `SSOHandler`

Recommendation: keep protocol-neutral page rendering in `main.go` or a shared package, then call `samlService.SSOHandler` only after confirmation.

**Step 4: Run test to verify it passes**

Run: `go test ./... -run "TestSAMLEntryShowsLoginPageBeforeRedirect|TestSAMLEntryContinuesFlowAfterConfirmation|TestGeneratedResponseParsesWithCrewjamServiceProvider"`

Expected: PASS.

**Step 5: Commit**

```bash
git add main.go main_test.go internal/samlmock/service_test.go internal/samlmock/service.go
git commit -m "feat: add login confirmation page to saml entry flow"
```

### Task 5: Finalize simple page content and repository verification

**Files:**
- Modify: `main.go`
- Modify: `README.md`
- Modify: `main_test.go`

**Step 1: Write the failing test**

Add a final assertion covering the page text and button label:

```go
func TestLoginPageContainsSingleLoginButton(t *testing.T) {
    router, err := buildRouter()
    require.NoError(t, err)

    rr := httptest.NewRecorder()
    req := httptest.NewRequest(http.MethodGet, "/cas/login?service=http://localhost:9000/callback", nil)

    router.ServeHTTP(rr, req)

    body := rr.Body.String()
    require.Contains(t, body, "模拟登录")
    require.Contains(t, body, ">登录<")
}
```

**Step 2: Run test to verify it fails**

Run: `go test ./...`

Expected: FAIL until the final page text is aligned with the approved design.

**Step 3: Write minimal implementation**

- finalize the simple HTML page text
- make sure the layout is readable on desktop and mobile
- optionally add one short README paragraph describing the confirmation page behavior

**Step 4: Run test to verify it passes**

Run: `go test ./...`

Expected: PASS for the full repository.

**Step 5: Commit**

```bash
git add main.go main_test.go README.md
git commit -m "feat: add simple protocol-specific login page"
```
