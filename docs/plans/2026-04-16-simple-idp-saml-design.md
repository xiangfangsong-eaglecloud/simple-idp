# Simple IdP SAML Mock Design

## Background

`simple-idp` currently provides two lightweight mock upstream protocols for downstream integration testing:

- OAuth2 authorization code flow via `/oauth2/sso` and `/oauth2/token`
- CAS login redirect via `/cas/login`

The downstream project `yunshu-idp` already supports SAML as a service provider (SP). For SAML testing, it can be configured with upstream IdP metadata and then:

1. Build an `AuthnRequest`
2. Redirect the browser to the upstream IdP SSO endpoint
3. Receive a signed `SAMLResponse` at its ACS endpoint
4. Parse the assertion and continue the local auth flow

The missing piece is a minimal SAML identity provider in `simple-idp` that is stable enough for repeated local integration testing.

## Goal

Add a minimal, fixed-user, no-login-page SAML IdP to `simple-idp` so that `yunshu-idp` can import `simple-idp` metadata and complete a basic SP-initiated SAML round-trip.

## Requirements

### Functional

- Expose IdP metadata for downstream import
- Accept SP-initiated SAML `AuthnRequest`
- Preserve and return `RelayState`
- Return a signed `SAMLResponse` to the SP ACS endpoint
- Include a fixed mock user in the assertion
- Work without any login UI or credential input

### Non-Functional

- Keep the implementation small and easy to run locally
- Keep the certificate stable across restarts so downstream metadata does not keep changing
- Avoid adding protocol features that are not needed for the current test goal

## Chosen Approach

Implement a library-assisted minimal mock IdP inside `simple-idp`.

The service will:

- publish static metadata at `GET /saml/metadata`
- accept SP-initiated requests at `GET /saml/sso`
- parse the incoming `SAMLRequest`
- build a fixed-user assertion
- sign the response with a local development certificate
- return an auto-submit HTML form that POSTs the `SAMLResponse` to the SP ACS URL

This approach is preferred over hand-written XML because it reduces risk around request parsing, timestamps, destinations, identifiers, and signature generation.

## Scope

### In Scope

- SP-initiated SAML flow
- HTTP-Redirect for inbound `AuthnRequest`
- HTTP-POST for outbound `SAMLResponse`
- Signed response and/or assertion
- Fixed mock attributes
- Static development key pair stored in the repository

### Out of Scope

- Login page
- SLO / logout flow
- IdP-initiated SAML
- Encrypted assertions
- Dynamic user lookup
- Multi-tenant metadata generation
- Artifact binding

## Proposed HTTP API

### `GET /saml/metadata`

Returns IdP metadata containing:

- Entity ID for `simple-idp`
- Signing certificate
- SingleSignOnService endpoint using HTTP-Redirect binding

This URL is the one configured in `yunshu-idp`.

### `GET /saml/sso`

Accepts:

- `SAMLRequest`
- `RelayState` (optional but echoed back when present)

Behavior:

1. Decode and parse the `AuthnRequest`
2. Extract the ACS URL and request ID
3. Build a success response for the fixed user
4. Return an HTML form that auto-submits to the ACS URL with:
   - `SAMLResponse`
   - `RelayState`

## Fixed Mock User

The IdP will return one built-in user. Initial default shape:

- `NameID`: `mock-user`
- `user_id`: `mock-user`
- `user_name`: `Mock User`
- `email`: `mock.user@example.com`
- `mobile`: `13800138000`

These attributes are enough for downstream script-based mapping and can be adjusted later without changing the protocol flow.

## Certificate Strategy

The repository will include a development-only certificate and private key under a testdata-style path.

Why static files instead of generating on startup:

- metadata remains stable across restarts
- `yunshu-idp` does not need reconfiguration after every restart
- local debugging is simpler

The certificate is only for local testing and not for production use.

## Protocol Flow

1. `yunshu-idp` imports `simple-idp` metadata from `/saml/metadata`
2. `yunshu-idp` starts SAML auth and redirects the browser to `/saml/sso?...`
3. `simple-idp` parses the `AuthnRequest`
4. `simple-idp` builds a successful SAML response for the fixed user
5. `simple-idp` signs the response and returns an auto-submit HTML page
6. The browser POSTs the response to the ACS endpoint in `yunshu-idp`
7. `yunshu-idp` parses the assertion and completes its existing flow

## Project Structure

To keep `main.go` small, the SAML logic will live in a dedicated internal package, for example:

- `internal/samlmock/service.go`
- `internal/samlmock/service_test.go`
- `testdata/saml/idp.crt`
- `testdata/saml/idp.key`

`main.go` will only wire routes and construct the SAML service.

## Error Handling

The mock IdP should fail clearly for malformed requests.

Expected behaviors:

- missing `SAMLRequest` -> `400 Bad Request`
- invalid base64 / invalid DEFLATE payload -> `400 Bad Request`
- invalid or unsupported `AuthnRequest` -> `400 Bad Request`
- missing ACS URL in request and metadata resolution failure -> `400 Bad Request`
- internal signing/build errors -> `500 Internal Server Error`

## Testing Strategy

Tests should cover:

- metadata endpoint returns XML with expected entity ID and SSO endpoint
- SSO endpoint rejects missing or malformed `SAMLRequest`
- SSO endpoint returns an auto-submit HTML form
- generated response contains:
  - ACS destination
  - original `RelayState`
  - response correlated to request ID
- response is signed in a way `yunshu-idp` can parse

At the repository level, `go test ./...` should remain the default verification command.

## Rollout Notes

Once implemented, downstream setup should be:

1. run `simple-idp`
2. open `http://<host>:8080/saml/metadata`
3. import that metadata into `yunshu-idp`
4. trigger SAML auth from `yunshu-idp`
5. verify the browser is redirected through `simple-idp` and POSTed back to the ACS endpoint

## Decision Summary

The final design is a minimal, stable, fixed-user SAML IdP mock that is purposely limited to the exact flow needed for local `yunshu-idp` integration testing.
