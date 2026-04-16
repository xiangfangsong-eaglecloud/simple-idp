package samlmock

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

type Config struct {
	EntityID        string
	SSOURL          string
	CertificatePath string
	PrivateKeyPath  string
}

type Service struct {
	cfg Config
	idp *saml.IdentityProvider
}

func NewService(cfg Config) (*Service, error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertificatePath, cfg.PrivateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load key pair: %w", err)
	}

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}

	privateKey, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key does not implement crypto.Signer")
	}

	metadataURL, err := url.Parse(cfg.EntityID)
	if err != nil {
		return nil, fmt.Errorf("parse entity id: %w", err)
	}

	ssoURL, err := url.Parse(cfg.SSOURL)
	if err != nil {
		return nil, fmt.Errorf("parse sso url: %w", err)
	}

	idp := &saml.IdentityProvider{
		Key:                     cert.PrivateKey,
		Signer:                  privateKey,
		Certificate:             leaf,
		MetadataURL:             *metadataURL,
		SSOURL:                  *ssoURL,
		Logger:                  log.New(io.Discard, "", 0),
		ServiceProviderProvider: dynamicServiceProviderProvider{},
		SessionProvider:         fixedSessionProvider{session: defaultSession()},
		SignatureMethod:         dsig.RSASHA256SignatureMethod,
	}

	return &Service{
		cfg: cfg,
		idp: idp,
	}, nil
}

func (s *Service) MetadataHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	s.idp.ServeMetadata(w, r)
}

func (s *Service) SSOHandler(w http.ResponseWriter, r *http.Request) {
	if getSAMLRequestValue(r) == "" {
		http.Error(w, "missing SAMLRequest", http.StatusBadRequest)
		return
	}

	s.idp.ServeSSO(w, r)
}

type fixedSessionProvider struct {
	session saml.Session
}

func (p fixedSessionProvider) GetSession(w http.ResponseWriter, r *http.Request, req *saml.IdpAuthnRequest) *saml.Session {
	session := p.session
	if session.ID == "" {
		session.ID = "mock-session"
	}
	if session.Index == "" {
		session.Index = session.ID
	}
	if session.CreateTime.IsZero() {
		session.CreateTime = time.Now().UTC()
	}
	if session.ExpireTime.IsZero() {
		session.ExpireTime = session.CreateTime.Add(time.Hour)
	}
	return &session
}

type dynamicServiceProviderProvider struct{}

func (dynamicServiceProviderProvider) GetServiceProvider(r *http.Request, serviceProviderID string) (*saml.EntityDescriptor, error) {
	authnRequest, err := parseAuthnRequest(r)
	if err != nil {
		return nil, err
	}

	acsURL := authnRequest.AssertionConsumerServiceURL
	if acsURL == "" {
		return nil, os.ErrNotExist
	}

	acsBinding := authnRequest.ProtocolBinding
	if acsBinding == "" {
		acsBinding = saml.HTTPPostBinding
	}

	wantAssertionsSigned := true
	isDefault := true

	return &saml.EntityDescriptor{
		EntityID: serviceProviderID,
		SPSSODescriptors: []saml.SPSSODescriptor{
			{
				SSODescriptor: saml.SSODescriptor{
					RoleDescriptor: saml.RoleDescriptor{
						ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
					},
				},
				WantAssertionsSigned: &wantAssertionsSigned,
				AssertionConsumerServices: []saml.IndexedEndpoint{
					{
						Binding:   acsBinding,
						Location:  acsURL,
						Index:     0,
						IsDefault: &isDefault,
					},
				},
			},
		},
	}, nil
}

func parseAuthnRequest(r *http.Request) (*saml.AuthnRequest, error) {
	rawRequest := getSAMLRequestValue(r)
	if rawRequest == "" {
		return nil, fmt.Errorf("missing SAMLRequest")
	}

	decoded, err := base64.StdEncoding.DecodeString(rawRequest)
	if err != nil {
		return nil, fmt.Errorf("decode SAMLRequest: %w", err)
	}

	requestXML, err := inflateRequest(r.Method, decoded)
	if err != nil {
		return nil, err
	}

	var authnRequest saml.AuthnRequest
	if err := xml.Unmarshal(requestXML, &authnRequest); err != nil {
		return nil, fmt.Errorf("unmarshal AuthnRequest: %w", err)
	}

	return &authnRequest, nil
}

func inflateRequest(method string, payload []byte) ([]byte, error) {
	if method == http.MethodPost {
		return payload, nil
	}

	reader := flate.NewReader(bytes.NewReader(payload))
	defer reader.Close()

	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("inflate SAMLRequest: %w", err)
	}
	return data, nil
}

func getSAMLRequestValue(r *http.Request) string {
	switch r.Method {
	case http.MethodGet:
		return r.URL.Query().Get("SAMLRequest")
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			return ""
		}
		return r.PostForm.Get("SAMLRequest")
	default:
		return ""
	}
}

func defaultSession() saml.Session {
	now := time.Now().UTC()

	return saml.Session{
		ID:             "mock-session",
		CreateTime:     now,
		ExpireTime:     now.Add(time.Hour),
		Index:          "mock-session",
		NameID:         "mock-user",
		NameIDFormat:   "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		UserName:       "mock-user",
		UserEmail:      "mock.user@example.com",
		UserCommonName: "Mock User",
		CustomAttributes: []saml.Attribute{
			stringAttribute("user_id", "user_id", "mock-user"),
			stringAttribute("user_name", "user_name", "Mock User"),
			stringAttribute("email", "email", "mock.user@example.com"),
			stringAttribute("mobile", "mobile", "13800138000"),
		},
	}
}

func stringAttribute(friendlyName, name, value string) saml.Attribute {
	return saml.Attribute{
		FriendlyName: friendlyName,
		Name:         name,
		NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
		Values: []saml.AttributeValue{
			{
				Type:  "xs:string",
				Value: value,
			},
		},
	}
}
