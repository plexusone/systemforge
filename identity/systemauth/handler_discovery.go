package systemauth

import (
	"context"
	"crypto/rsa"
	"net/http"
	"slices"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/plexusone/systemforge/identity/dpopproof"
)

// registerDiscoveryEndpoints registers OIDC discovery endpoints.
func (s *Server) registerDiscoveryEndpoints() {
	// OpenID Connect Discovery
	huma.Register(s.huma, huma.Operation{
		OperationID: "openidConfiguration",
		Method:      http.MethodGet,
		Path:        "/.well-known/openid-configuration",
		Summary:     "OpenID Connect Discovery",
		Description: "Returns the OpenID Provider configuration (RFC 8414).",
		Tags:        []string{"Discovery"},
	}, s.openIDConfigHandler)

	// JSON Web Key Set
	huma.Register(s.huma, huma.Operation{
		OperationID: "jwks",
		Method:      http.MethodGet,
		Path:        "/.well-known/jwks.json",
		Summary:     "JSON Web Key Set",
		Description: "Returns the public keys used to sign tokens (RFC 7517).",
		Tags:        []string{"Discovery"},
	}, s.jwksHandler)
}

// OpenIDConfiguration represents the OpenID Provider configuration.
type OpenIDConfiguration struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint,omitempty"`
	JwksURI                           string   `json:"jwks_uri"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	IntrospectionEndpoint             string   `json:"introspection_endpoint,omitempty"`
	RevocationEndpoint                string   `json:"revocation_endpoint,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	ResponseModesSupported            []string `json:"response_modes_supported,omitempty"`
	GrantTypesSupported               []string `json:"grant_types_supported,omitempty"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	ClaimsSupported                   []string `json:"claims_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
	DPoPSigningAlgValuesSupported     []string `json:"dpop_signing_alg_values_supported,omitempty"`
	// SignInMethodsSupported lists the sign-in methods the server offers
	// people (github, google, email), in the order its sign-in page lists
	// them. It is a SystemForge extension of the discovery document, so a
	// relying party builds its buttons from the deployment instead of listing
	// providers by hand. Absent when the server has no browser sign-in.
	SignInMethodsSupported []string `json:"sf_sign_in_methods_supported,omitempty"`
}

// OpenIDConfigInput is the input for the discovery endpoint (no params).
type OpenIDConfigInput struct{}

// OpenIDConfigOutput wraps the OpenID configuration response.
type OpenIDConfigOutput struct {
	Body OpenIDConfiguration
}

func (s *Server) openIDConfigHandler(ctx context.Context, _ *OpenIDConfigInput) (*OpenIDConfigOutput, error) {
	config := s.OpenIDConfiguration()
	// While sign-in mail is halted (ADR-025), email is not offered.
	if s.social != nil && s.social.email != nil && s.mail.signInHalted(ctx) != nil {
		config.SignInMethodsSupported = slices.DeleteFunc(config.SignInMethodsSupported, func(m string) bool { return m == emailLoginProvider })
	}
	return &OpenIDConfigOutput{Body: config}, nil
}

// OpenIDConfiguration returns the OpenID Provider configuration served at
// /.well-known/openid-configuration. A relying party in the same process
// can use it instead of fetching the discovery document over the network.
func (s *Server) OpenIDConfiguration() OpenIDConfiguration {
	issuer := s.config.Issuer

	config := OpenIDConfiguration{
		Issuer:                issuer,
		AuthorizationEndpoint: issuer + "/oauth/authorize",
		TokenEndpoint:         issuer + "/oauth/token",
		UserinfoEndpoint:      issuer + UserInfoPath,
		JwksURI:               issuer + "/.well-known/jwks.json",
		IntrospectionEndpoint: issuer + "/oauth/introspect",
		RevocationEndpoint:    issuer + "/oauth/revoke",
		ResponseTypesSupported: []string{
			"code",
		},
		ResponseModesSupported: []string{
			"query",
			"fragment",
		},
		GrantTypesSupported: []string{
			"authorization_code",
			"client_credentials",
			"refresh_token",
		},
		SubjectTypesSupported: []string{
			"public",
		},
		IDTokenSigningAlgValuesSupported: []string{
			"RS256",
		},
		TokenEndpointAuthMethodsSupported: []string{
			"client_secret_basic",
			"client_secret_post",
			"none",
		},
		ScopesSupported: []string{
			"openid",
			"profile",
			"email",
			"offline_access",
		},
		ClaimsSupported: []string{
			"sub",
			"iss",
			"aud",
			"exp",
			"iat",
			"name",
			"picture",
			"email",
			"email_verified",
			EmailVerifiedAtClaim,
		},
		CodeChallengeMethodsSupported: []string{
			"S256",
		},
		// RFC 9449 §5.1: the algorithms accepted for DPoP proofs.
		DPoPSigningAlgValuesSupported: append([]string(nil), dpopproof.Algorithms...),
	}
	if !s.clientCredentialsServed() {
		config.GrantTypesSupported = slices.DeleteFunc(config.GrantTypesSupported, func(g string) bool { return g == grantTypeClientCredentials })
	}
	if s.jwtBearerEnabled() {
		config.GrantTypesSupported = append(config.GrantTypesSupported, GrantTypeJWTBearer)
	}
	config.SignInMethodsSupported = s.SignInMethods()

	return config
}

// JWKSInput is the input for the JWKS endpoint (no params).
type JWKSInput struct{}

// JWKSOutput wraps the JWKS response.
type JWKSOutput struct {
	Body jose.JSONWebKeySet
}

func (s *Server) jwksHandler(_ context.Context, _ *JWKSInput) (*JWKSOutput, error) {
	// The signing key first, then the previous or pre-staged verification
	// keys (keys.verification_keys).
	return &JWKSOutput{Body: s.keys.JWKS()}, nil
}

// PublicKey returns the public RSA key for external verification.
func (s *Server) PublicKey() *rsa.PublicKey {
	return &s.key.PublicKey
}
