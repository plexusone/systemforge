package systemauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/opensecurity-dev/oauthkit"
	"github.com/opensecurity-dev/oauthkit/handler/openid"

	"github.com/plexusone/systemforge/authz"
	"github.com/plexusone/systemforge/identity/accesschange"
	"github.com/plexusone/systemforge/identity/clientassertion"
	"github.com/plexusone/systemforge/identity/ent"
	"github.com/plexusone/systemforge/identity/ent/oauthapp"
	"github.com/plexusone/systemforge/identity/ent/oauthauthcode"
	"github.com/plexusone/systemforge/identity/ent/oauthtoken"
)

// ownerIDContextKey is used to pass owner ID through context.
type ownerIDContextKey struct{}

// ContextWithOwnerID adds an owner ID to the context.
func ContextWithOwnerID(ctx context.Context, ownerID uuid.UUID) context.Context {
	return context.WithValue(ctx, ownerIDContextKey{}, ownerID)
}

// EntStorage implements Storage using Ent ORM.
type EntStorage struct {
	db             *ent.Client
	defaultOwnerID uuid.UUID
	accessSink     accesschange.Sink

	// syncer and syncMode are passed to the principal service that
	// deactivates and reactivates humans (UpdateHuman).
	syncer   authz.RelationshipSyncer
	syncMode authz.SyncMode
	logger   *slog.Logger
}

// EntStorageOption configures EntStorage.
type EntStorageOption func(*EntStorage)

// WithDefaultOwner sets the default owner ID for new clients.
// This is used when creating clients without an explicit owner context.
func WithDefaultOwner(ownerID uuid.UUID) EntStorageOption {
	return func(s *EntStorage) {
		s.defaultOwnerID = ownerID
	}
}

// WithEntAccessChangeSink announces RevokeSubjectTokens to sink after it
// commits (ADR-010). The access-change record is written whether or not a
// sink is set.
func WithEntAccessChangeSink(sink accesschange.Sink) EntStorageOption {
	return func(s *EntStorage) { s.accessSink = sink }
}

// WithEntAuthzSyncer sets the authorization syncer UpdateHuman deactivates
// and reactivates principals with (package identity/principal): a
// deactivation removes the principal's relationships from the
// authorization graph before it commits, and a reactivation writes back
// those its rows still call for, honoring mode. Set it whenever
// authorization is relationship-based (mode rebac), with the syncer given
// to WithSocialAuthzSyncer; without it nothing is written to a graph.
func WithEntAuthzSyncer(syncer authz.RelationshipSyncer, mode authz.SyncMode) EntStorageOption {
	return func(s *EntStorage) {
		s.syncer = syncer
		s.syncMode = mode
	}
}

// WithEntLogger sets the logger for failures EntStorage logs instead of
// returning, such as a reactivated principal's access that could not be
// written to the graph in authz.SyncModeEventual. Defaults to
// slog.Default.
func WithEntLogger(logger *slog.Logger) EntStorageOption {
	return func(s *EntStorage) { s.logger = logger }
}

// NewEntStorage creates a new Ent-backed storage.
func NewEntStorage(db *ent.Client, opts ...EntStorageOption) *EntStorage {
	s := &EntStorage{db: db}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Ensure EntStorage implements Storage.
var _ Storage = (*EntStorage)(nil)

// hashToken creates a SHA256 signature of a token for secure storage.
func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// --- ClientManager Interface ---

// GetClient loads an OAuth client by its client_id.
func (s *EntStorage) GetClient(ctx context.Context, clientID string) (oauthkit.Client, error) {
	app, err := s.db.OAuthApp.Query().
		Where(oauthapp.ClientIDEQ(clientID)).
		Where(oauthapp.ActiveEQ(true)).
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, oauthkit.ErrNotFound
		}
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}

	client := s.entAppToClient(app)
	if err := s.loadSecrets(ctx, app, client); err != nil {
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}
	return client, nil
}

// loadSecrets sets the client's secret hashes from its active secrets
// (see ActiveClientSecretHashes): the newest is SecretHash, which new
// client authentication is checked against first, and the others are
// accepted as rotated secrets. A public client has none.
func (s *EntStorage) loadSecrets(ctx context.Context, app *ent.OAuthApp, client *Client) error {
	if app.Public {
		return nil
	}
	hashes, err := ActiveClientSecretHashes(ctx, s.db, app.ID)
	if err != nil {
		return err
	}
	for i, h := range hashes {
		if i == 0 {
			client.SecretHash = h
			continue
		}
		client.RotatedSecretHashes = append(client.RotatedSecretHashes, h)
	}
	return nil
}

// CreateClient creates a new OAuth client.
func (s *EntStorage) CreateClient(ctx context.Context, client *Client) error {
	if err := validateClientMetadata(client); err != nil {
		return err
	}
	party := client.EffectiveParty()

	// Determine app type from client type
	appType := oauthapp.AppTypeWeb
	if client.IsPublic() {
		appType = oauthapp.AppTypeSpa
	}

	// Create the app
	builder := s.db.OAuthApp.Create().
		SetClientID(client.ID).
		SetName(client.Name).
		SetAppType(appType).
		SetRedirectUris(client.RedirectURIs).
		SetAllowedScopes(client.Scopes).
		SetAllowedGrants(client.GrantTypes).
		SetAllowedResponseTypes(client.ResponseTypes).
		SetPublic(client.IsPublic()).
		SetManagedPrincipalsEnabled(client.ManagedPrincipalsEnabled).
		SetAllowBearerTokens(client.AllowBearerTokens).
		SetParty(oauthapp.Party(party)).
		SetFirstParty(party == PartyFirst)

	if client.Description != "" {
		builder.SetDescription(client.Description)
	}
	if client.LogoURL != "" {
		builder.SetLogoURL(client.LogoURL)
	}
	if client.BackchannelLogoutURI != "" {
		builder.SetBackchannelLogoutURI(client.BackchannelLogoutURI)
	}

	// Set token TTLs if custom
	if client.AccessTokenLifetime != nil {
		builder.SetAccessTokenTTL(int(accesschange.ClampAccessTokenLifetime(*client.AccessTokenLifetime).Seconds()))
	}
	if client.RefreshTokenLifetime != nil {
		builder.SetRefreshTokenTTL(int(client.RefreshTokenLifetime.Seconds()))
	}
	if client.LoginTokenTTL != nil {
		builder.SetLoginTokenTTL(int(client.LoginTokenTTL.Seconds()))
	}

	// Set owner ID - use default if configured, otherwise use nil UUID
	ownerID := s.defaultOwnerID
	if ownerID == uuid.Nil {
		// Check context for owner ID
		if ctxOwnerID, ok := ctx.Value(ownerIDContextKey{}).(uuid.UUID); ok {
			ownerID = ctxOwnerID
		}
	}
	builder.SetOwnerID(ownerID)

	app, err := builder.Save(ctx)
	if err != nil {
		if ent.IsConstraintError(err) {
			exists, qerr := s.db.OAuthApp.Query().Where(oauthapp.ClientIDEQ(client.ID)).Exist(ctx)
			if qerr != nil {
				return fmt.Errorf("failed to create client: %w", errors.Join(err, qerr))
			}
			if exists {
				return fmt.Errorf("%w: %s", ErrClientExists, client.ID)
			}
		}
		return fmt.Errorf("failed to create client: %w", err)
	}

	// If there's a secret, create a secret entry
	if client.SecretHash != "" {
		_, err = s.db.OAuthAppSecret.Create().
			SetAppID(app.ID).
			SetSecretHash(client.SecretHash).
			SetSecretPrefix(client.ID[:min(8, len(client.ID))]).
			Save(ctx)
		if err != nil {
			// Clean up the app if secret creation fails; a failed cleanup
			// leaves a client without a secret, so report it too.
			err = fmt.Errorf("failed to create client secret: %w", err)
			if derr := s.db.OAuthApp.DeleteOne(app).Exec(ctx); derr != nil {
				return errors.Join(err, fmt.Errorf("removing the client after the failure: %w", derr))
			}
			return err
		}
	}

	return nil
}

// GetClientByID retrieves a client by ID.
func (s *EntStorage) GetClientByID(ctx context.Context, id string) (*Client, error) {
	app, err := s.db.OAuthApp.Query().
		Where(oauthapp.ClientIDEQ(id)).
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, ErrClientNotFound
		}
		return nil, fmt.Errorf("failed to get client: %w", err)
	}

	client := s.entAppToClient(app)
	if err := s.loadSecrets(ctx, app, client); err != nil {
		return nil, err
	}
	return client, nil
}

// UpdateClient updates an existing client.
func (s *EntStorage) UpdateClient(ctx context.Context, client *Client) error {
	if err := validateClientMetadata(client); err != nil {
		return err
	}
	party := client.EffectiveParty()
	app, err := s.db.OAuthApp.Query().
		Where(oauthapp.ClientIDEQ(client.ID)).
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return ErrClientNotFound
		}
		return fmt.Errorf("failed to find client: %w", err)
	}

	builder := s.db.OAuthApp.UpdateOne(app).
		SetName(client.Name).
		SetRedirectUris(client.RedirectURIs).
		SetAllowedScopes(client.Scopes).
		SetAllowedGrants(client.GrantTypes).
		SetAllowedResponseTypes(client.ResponseTypes).
		SetManagedPrincipalsEnabled(client.ManagedPrincipalsEnabled).
		SetAllowBearerTokens(client.AllowBearerTokens).
		SetParty(oauthapp.Party(party)).
		SetFirstParty(party == PartyFirst)

	if client.Description != "" {
		builder.SetDescription(client.Description)
	}
	if client.LogoURL != "" {
		builder.SetLogoURL(client.LogoURL)
	} else {
		builder.ClearLogoURL()
	}
	if client.BackchannelLogoutURI != "" {
		builder.SetBackchannelLogoutURI(client.BackchannelLogoutURI)
	} else {
		builder.ClearBackchannelLogoutURI()
	}

	if client.AccessTokenLifetime != nil {
		builder.SetAccessTokenTTL(int(accesschange.ClampAccessTokenLifetime(*client.AccessTokenLifetime).Seconds()))
	}
	if client.RefreshTokenLifetime != nil {
		builder.SetRefreshTokenTTL(int(client.RefreshTokenLifetime.Seconds()))
	}
	if client.LoginTokenTTL != nil {
		builder.SetLoginTokenTTL(int(client.LoginTokenTTL.Seconds()))
	} else {
		builder.ClearLoginTokenTTL()
	}

	_, err = builder.Save(ctx)
	if err != nil {
		return fmt.Errorf("failed to update client: %w", err)
	}

	return nil
}

// DeleteClient deletes a client.
func (s *EntStorage) DeleteClient(ctx context.Context, id string) error {
	app, err := s.db.OAuthApp.Query().
		Where(oauthapp.ClientIDEQ(id)).
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return ErrClientNotFound
		}
		return fmt.Errorf("failed to find client: %w", err)
	}

	// Soft delete by marking inactive
	_, err = s.db.OAuthApp.UpdateOne(app).
		SetActive(false).
		SetRevokedAt(time.Now()).
		Save(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete client: %w", err)
	}

	return nil
}

// ListClients returns all clients.
func (s *EntStorage) ListClients(ctx context.Context) ([]*Client, error) {
	apps, err := s.db.OAuthApp.Query().
		Where(oauthapp.ActiveEQ(true)).
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list clients: %w", err)
	}

	clients := make([]*Client, len(apps))
	for i, app := range apps {
		clients[i] = s.entAppToClient(app)
	}

	return clients, nil
}

// --- Authorization Code Storage ---

// CreateAuthorizeCodeSession stores an authorization code session.
func (s *EntStorage) CreateAuthorizeCodeSession(ctx context.Context, code string, request oauthkit.Requester) error {
	signature := hashToken(code)
	client := request.GetClient()
	session := request.GetSession()

	// Get the app by client ID
	app, err := s.db.OAuthApp.Query().
		Where(oauthapp.ClientIDEQ(client.GetID())).
		First(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}

	// Serialize the request (including the session) for later reconstruction
	requestData, err := s.serializeRequest(request)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}

	subject := sessionSubject(session)
	builder := s.db.OAuthAuthCode.Create().
		SetCodeSignature(signature).
		SetAppID(app.ID).
		SetSubject(subject).
		SetRedirectURI(request.GetRequestForm().Get("redirect_uri")).
		SetScopes(scopesToStrings(request.GetGrantedScopes())).
		SetState(request.GetRequestForm().Get("state")).
		SetRequestData(requestData).
		SetExpiresAt(codeExpiry(session))

	// Store PKCE challenge if present
	if challenge := request.GetRequestForm().Get("code_challenge"); challenge != "" {
		builder.SetCodeChallenge(challenge)
		builder.SetCodeChallengeMethod(request.GetRequestForm().Get("code_challenge_method"))
	}

	// Store nonce for OIDC
	if nonce := request.GetRequestForm().Get("nonce"); nonce != "" {
		builder.SetNonce(nonce)
	}

	_, err = builder.Save(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}

	return nil
}

// codeExpiry returns the authorization code expiry recorded in session, or
// ten minutes from now when the session carries none.
func codeExpiry(session oauthkit.Session) time.Time {
	if session != nil {
		if exp := session.GetExpiresAt(oauthkit.AuthorizeCode); !exp.IsZero() {
			return exp
		}
	}
	return time.Now().Add(10 * time.Minute)
}

// GetAuthorizeCodeSession retrieves an authorization code session. A code
// that was already exchanged returns the request together with
// oauthkit.ErrInvalidatedAuthorizeCode so Fosite can revoke the tokens issued
// from it (authorization code replay).
func (s *EntStorage) GetAuthorizeCodeSession(ctx context.Context, code string, session oauthkit.Session) (oauthkit.Requester, error) {
	signature := hashToken(code)

	authCode, err := s.db.OAuthAuthCode.Query().
		Where(oauthauthcode.CodeSignatureEQ(signature)).
		WithApp().
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, oauthkit.ErrNotFound
		}
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}

	req := oauthkit.NewRequest()
	req.Client = s.entAppToClient(authCode.Edges.App)
	req.GrantedScope = authCode.Scopes
	req.RequestedAt = authCode.CreatedAt
	if err := s.restoreRequest(authCode.RequestData, req, session); err != nil {
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}

	if authCode.Used {
		return req, oauthkit.ErrInvalidatedAuthorizeCode
	}

	if time.Now().After(authCode.ExpiresAt) {
		return nil, oauthkit.ErrTokenExpired
	}

	return req, nil
}

// InvalidateAuthorizeCodeSession marks an authorization code as used.
//
// The update only matches an unused code, so it is the single point where
// one exchange wins. Fosite reads the code before invalidating it, and this
// storage does not run the two in one transaction, so two concurrent
// exchanges can both read it as unused; the one that does not win here gets
// oauthkit.ErrInvalidatedAuthorizeCode and issues no tokens.
func (s *EntStorage) InvalidateAuthorizeCodeSession(ctx context.Context, code string) error {
	signature := hashToken(code)

	n, err := s.db.OAuthAuthCode.Update().
		Where(oauthauthcode.CodeSignatureEQ(signature), oauthauthcode.UsedEQ(false)).
		SetUsed(true).
		SetUsedAt(time.Now()).
		Save(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	if n == 0 {
		exists, err := s.db.OAuthAuthCode.Query().
			Where(oauthauthcode.CodeSignatureEQ(signature)).
			Exist(ctx)
		if err != nil {
			return oauthkit.ErrServerError.WithWrap(err)
		}
		if !exists {
			return oauthkit.ErrNotFound
		}
		return oauthkit.ErrInvalidatedAuthorizeCode
	}

	return nil
}

// --- Access Token Storage ---

// CreateAccessTokenSession stores an access token session.
func (s *EntStorage) CreateAccessTokenSession(ctx context.Context, signature string, request oauthkit.Requester) error {
	builder, err := s.tokenBuilder(ctx, request)
	if err != nil {
		return err
	}
	builder.SetAccessTokenSignature(hashToken(signature))

	if _, err := builder.Save(ctx); err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	return nil
}

// tokenBuilder prepares a token row for request: app, subject, scopes,
// expiries, token family and the serialized request with its session.
func (s *EntStorage) tokenBuilder(ctx context.Context, request oauthkit.Requester) (*ent.OAuthTokenCreate, error) {
	session := request.GetSession()

	app, err := s.db.OAuthApp.Query().
		Where(oauthapp.ClientIDEQ(request.GetClient().GetID())).
		First(ctx)
	if err != nil {
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}

	requestData, err := s.serializeRequest(request)
	if err != nil {
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}

	subject := sessionSubject(session)
	builder := s.db.OAuthToken.Create().
		SetAppID(app.ID).
		SetSubject(subject).
		SetScopes(scopesToStrings(request.GetGrantedScopes())).
		SetAudience(scopesToStrings(request.GetGrantedAudience())).
		SetAccessExpiresAt(session.GetExpiresAt(oauthkit.AccessToken)).
		SetRequestData(requestData)

	// The Fosite request ID identifies the token family across rotations.
	if familyID, err := uuid.Parse(request.GetID()); err == nil {
		builder.SetFamilyID(familyID)
	}
	return builder, nil
}

// tokenRequest rebuilds the Fosite request stored with a token row.
func (s *EntStorage) tokenRequest(token *ent.OAuthToken, session oauthkit.Session) (*oauthkit.Request, error) {
	req := oauthkit.NewRequest()
	req.Client = s.entAppToClient(token.Edges.App)
	req.GrantedScope = token.Scopes
	req.GrantedAudience = token.Audience
	req.RequestedAt = token.CreatedAt
	req.ID = token.FamilyID.String()
	if err := s.restoreRequest(token.RequestData, req, session); err != nil {
		return nil, err
	}
	return req, nil
}

// GetAccessTokenSession retrieves an access token session.
func (s *EntStorage) GetAccessTokenSession(ctx context.Context, signature string, session oauthkit.Session) (oauthkit.Requester, error) {
	token, err := s.db.OAuthToken.Query().
		Where(oauthtoken.AccessTokenSignatureEQ(hashToken(signature))).
		WithApp().
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, oauthkit.ErrNotFound
		}
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}

	if token.Revoked {
		return nil, oauthkit.ErrInactiveToken
	}

	if time.Now().After(token.AccessExpiresAt) {
		return nil, oauthkit.ErrTokenExpired
	}

	req, err := s.tokenRequest(token, session)
	if err != nil {
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}
	return req, nil
}

// DeleteAccessTokenSession removes an access token session. A row that
// also carries a refresh token is marked revoked instead, so the refresh
// token's reuse can still be detected.
func (s *EntStorage) DeleteAccessTokenSession(ctx context.Context, signature string) error {
	sig := hashToken(signature)
	if _, err := s.db.OAuthToken.Delete().
		Where(oauthtoken.AccessTokenSignatureEQ(sig), oauthtoken.RefreshTokenSignatureIsNil()).
		Exec(ctx); err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	_, err := s.db.OAuthToken.Update().
		Where(oauthtoken.AccessTokenSignatureEQ(sig)).
		SetRevoked(true).
		SetRevokedAt(time.Now()).
		SetRevokedReason("deleted").
		Save(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	return nil
}

// --- Refresh Token Storage ---

// CreateRefreshTokenSession stores a refresh token session. Fosite creates
// the paired access token first; the refresh token is attached to that row
// so revoking either revokes both.
func (s *EntStorage) CreateRefreshTokenSession(ctx context.Context, signature string, accessSignature string, request oauthkit.Requester) error {
	refreshSig := hashToken(signature)
	refreshExp := request.GetSession().GetExpiresAt(oauthkit.RefreshToken)

	if accessSignature != "" {
		update := s.db.OAuthToken.Update().
			Where(oauthtoken.AccessTokenSignatureEQ(hashToken(accessSignature))).
			SetRefreshTokenSignature(refreshSig)
		if !refreshExp.IsZero() {
			update.SetRefreshExpiresAt(refreshExp)
		}
		n, err := update.Save(ctx)
		if err != nil {
			return oauthkit.ErrServerError.WithWrap(err)
		}
		if n > 0 {
			return nil
		}
	}

	builder, err := s.tokenBuilder(ctx, request)
	if err != nil {
		return err
	}
	accessKey := accessSignature
	if accessKey == "" {
		// The access token signature column is required and unique.
		accessKey = "refresh-only:" + signature
	}
	builder.SetAccessTokenSignature(hashToken(accessKey)).
		SetRefreshTokenSignature(refreshSig)
	if !refreshExp.IsZero() {
		builder.SetRefreshExpiresAt(refreshExp)
	}
	if _, err := builder.Save(ctx); err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	return nil
}

// GetRefreshTokenSession retrieves a refresh token session. A revoked
// (rotated) refresh token returns the request together with
// oauthkit.ErrInactiveToken so Fosite detects reuse and revokes the whole
// token family.
func (s *EntStorage) GetRefreshTokenSession(ctx context.Context, signature string, session oauthkit.Session) (oauthkit.Requester, error) {
	token, err := s.db.OAuthToken.Query().
		Where(oauthtoken.RefreshTokenSignatureEQ(hashToken(signature))).
		WithApp().
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, oauthkit.ErrNotFound
		}
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}

	req, err := s.tokenRequest(token, session)
	if err != nil {
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}

	if token.Revoked {
		return req, oauthkit.ErrInactiveToken
	}

	if token.RefreshExpiresAt != nil && time.Now().After(*token.RefreshExpiresAt) {
		return nil, oauthkit.ErrTokenExpired
	}

	return req, nil
}

// DeleteRefreshTokenSession removes a refresh token session.
func (s *EntStorage) DeleteRefreshTokenSession(ctx context.Context, signature string) error {
	_, err := s.db.OAuthToken.Update().
		Where(oauthtoken.RefreshTokenSignatureEQ(hashToken(signature))).
		SetRevoked(true).
		SetRevokedAt(time.Now()).
		SetRevokedReason("deleted").
		Save(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	return nil
}

// RevokeRefreshToken revokes every token of the family identified by the
// Fosite request ID.
func (s *EntStorage) RevokeRefreshToken(ctx context.Context, requestID string) error {
	return s.revokeFamily(ctx, requestID, "revoked")
}

// RevokeAccessToken revokes every token of the family identified by the
// Fosite request ID. Access and refresh tokens share rows, so this is the
// same operation as RevokeRefreshToken.
func (s *EntStorage) RevokeAccessToken(ctx context.Context, requestID string) error {
	return s.revokeFamily(ctx, requestID, "revoked")
}

// RotateRefreshToken retires the current tokens of the family before Fosite
// stores their replacements. Retired rows stay (revoked) so that reuse of
// an old refresh token is detected.
//
// The refresh token being presented is retired first, by an update that only
// matches it while it is active, so of two concurrent refreshes with the same
// token only one rotates; the other gets oauthkit.ErrInactiveToken and issues
// no tokens. A later use of the retired token is caught by
// GetRefreshTokenSession, and Fosite then revokes the family.
func (s *EntStorage) RotateRefreshToken(ctx context.Context, requestID string, refreshTokenSignature string) error {
	n, err := s.db.OAuthToken.Update().
		Where(
			oauthtoken.RefreshTokenSignatureEQ(hashToken(refreshTokenSignature)),
			oauthtoken.RevokedEQ(false),
		).
		SetRevoked(true).
		SetRevokedAt(time.Now()).
		SetRevokedReason("rotated").
		Save(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	if n == 0 {
		return oauthkit.ErrInactiveToken
	}
	return s.revokeFamily(ctx, requestID, "rotated")
}

func (s *EntStorage) revokeFamily(ctx context.Context, requestID, reason string) error {
	familyID, err := uuid.Parse(requestID)
	if err != nil {
		// Fosite request IDs are UUIDs; anything else has no stored family.
		return nil
	}
	_, err = s.db.OAuthToken.Update().
		Where(oauthtoken.FamilyIDEQ(familyID), oauthtoken.RevokedEQ(false)).
		SetRevoked(true).
		SetRevokedAt(time.Now()).
		SetRevokedReason(reason).
		Save(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	return nil
}

// RevokeSubjectTokens implements SubjectTokenRevoker.
func (s *EntStorage) RevokeSubjectTokens(ctx context.Context, subject string) error {
	if subject == "" {
		return nil
	}
	tx, err := s.db.Tx(ctx)
	if err != nil {
		return fmt.Errorf("revoking tokens for subject: %w", err)
	}
	if _, err = tx.OAuthToken.Update().
		Where(oauthtoken.SubjectEQ(subject), oauthtoken.RevokedEQ(false)).
		SetRevoked(true).
		SetRevokedAt(time.Now()).
		SetRevokedReason("logout").
		Save(ctx); err != nil {
		return errors.Join(fmt.Errorf("revoking tokens for subject: %w", err), tx.Rollback())
	}
	// A subject that is a principal also loses the access tokens already
	// issued at once (ADR-010); a client's subject is not a principal.
	var changes []accesschange.Change
	if id, perr := uuid.Parse(subject); perr == nil {
		change, rerr := accesschange.Record(ctx, tx, accesschange.Change{PrincipalID: id, Reason: accesschange.SessionsRevoked})
		if rerr != nil {
			return errors.Join(rerr, tx.Rollback())
		}
		changes = append(changes, change)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("revoking tokens for subject: %w", err)
	}
	accesschange.Publish(s.accessSink, changes...)
	return nil
}

// --- PKCE Storage ---

// CreatePKCERequestSession records the PKCE challenge on the authorization
// code row (Fosite stores the code first and strips the challenge from the
// request it hands to CreateAuthorizeCodeSession).
func (s *EntStorage) CreatePKCERequestSession(ctx context.Context, signature string, requester oauthkit.Requester) error {
	form := requester.GetRequestForm()
	challenge := form.Get("code_challenge")
	if challenge == "" {
		return nil
	}
	method := form.Get("code_challenge_method")
	if method == "" {
		method = "plain"
	}
	n, err := s.db.OAuthAuthCode.Update().
		Where(oauthauthcode.CodeSignatureEQ(hashToken(signature))).
		SetCodeChallenge(challenge).
		SetCodeChallengeMethod(method).
		Save(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	if n == 0 {
		return oauthkit.ErrServerError.WithHint("PKCE session has no matching authorization code.")
	}
	return nil
}

// GetPKCERequestSession gets the PKCE session for a code: the stored
// authorization request with the code challenge restored to its form.
func (s *EntStorage) GetPKCERequestSession(ctx context.Context, signature string, session oauthkit.Session) (oauthkit.Requester, error) {
	authCode, err := s.db.OAuthAuthCode.Query().
		Where(oauthauthcode.CodeSignatureEQ(hashToken(signature))).
		WithApp().
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, oauthkit.ErrNotFound
		}
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}
	req := oauthkit.NewRequest()
	req.Client = s.entAppToClient(authCode.Edges.App)
	if err := s.restoreRequest(authCode.RequestData, req, session); err != nil {
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}
	if authCode.CodeChallenge != "" {
		req.Form.Set("code_challenge", authCode.CodeChallenge)
		req.Form.Set("code_challenge_method", authCode.CodeChallengeMethod)
	}
	return req, nil
}

// DeletePKCERequestSession is a no-op: the PKCE data lives on the
// authorization code row, which the authorization code handler invalidates
// once the exchange completes. Invalidating it here would make the code
// look replayed to the authorization code handler.
func (s *EntStorage) DeletePKCERequestSession(ctx context.Context, signature string) error {
	return nil
}

// --- OpenID Connect Sessions ---

// oidcCodeKey keys the OIDC session row for a raw authorization code. It is
// stored in the authorization code table under a distinct prefix.
func oidcCodeKey(authorizeCode string) string {
	return "oidc:" + hashToken(authorizeCode)
}

// CreateOpenIDConnectSession stores the OIDC session for an authorization code.
func (s *EntStorage) CreateOpenIDConnectSession(ctx context.Context, authorizeCode string, requester oauthkit.Requester) error {
	app, err := s.db.OAuthApp.Query().
		Where(oauthapp.ClientIDEQ(requester.GetClient().GetID())).
		First(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	requestData, err := s.serializeRequest(requester)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	_, err = s.db.OAuthAuthCode.Create().
		SetCodeSignature(oidcCodeKey(authorizeCode)).
		SetAppID(app.ID).
		SetSubject(sessionSubject(requester.GetSession())).
		SetRedirectURI(requester.GetRequestForm().Get("redirect_uri")).
		SetScopes(scopesToStrings(requester.GetGrantedScopes())).
		SetRequestData(requestData).
		SetExpiresAt(codeExpiry(requester.GetSession())).
		Save(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	return nil
}

// GetOpenIDConnectSession returns the OIDC session for an authorization code.
func (s *EntStorage) GetOpenIDConnectSession(ctx context.Context, authorizeCode string, requester oauthkit.Requester) (oauthkit.Requester, error) {
	row, err := s.db.OAuthAuthCode.Query().
		Where(oauthauthcode.CodeSignatureEQ(oidcCodeKey(authorizeCode))).
		WithApp().
		First(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, openid.ErrNoSessionFound
		}
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}
	req := oauthkit.NewRequest()
	req.Client = s.entAppToClient(row.Edges.App)
	req.GrantedScope = row.Scopes
	req.RequestedAt = row.CreatedAt
	if err := s.restoreRequest(row.RequestData, req, &Session{}); err != nil {
		return nil, oauthkit.ErrServerError.WithWrap(err)
	}
	return req, nil
}

// DeleteOpenIDConnectSession removes the OIDC session for an authorization code.
func (s *EntStorage) DeleteOpenIDConnectSession(ctx context.Context, authorizeCode string) error {
	_, err := s.db.OAuthAuthCode.Delete().
		Where(oauthauthcode.CodeSignatureEQ(oidcCodeKey(authorizeCode))).
		Exec(ctx)
	if err != nil {
		return oauthkit.ErrServerError.WithWrap(err)
	}
	return nil
}

// --- Client Assertion JWT Tracking ---

// ClientAssertionJWTValid implements oauthkit.ClientManager: it reports
// oauthkit.ErrJTIKnown for a client-assertion JWT ID that is already used.
func (s *EntStorage) ClientAssertionJWTValid(ctx context.Context, jti string) error {
	return clientassertion.NewJTIStore(s.db).Valid(ctx, jti)
}

// SetClientAssertionJWT implements oauthkit.ClientManager: it records a
// client-assertion JWT ID as used until exp.
func (s *EntStorage) SetClientAssertionJWT(ctx context.Context, jti string, exp time.Time) error {
	return clientassertion.NewJTIStore(s.db).Mark(ctx, jti, exp)
}

// --- Helper Functions ---

// entAppParty returns an application's party. A row written before the
// party column existed has none; its deprecated first_party flag decides.
func entAppParty(app *ent.OAuthApp) ClientParty {
	if app.Party != nil {
		return ClientParty(*app.Party)
	}
	if app.FirstParty {
		return PartyFirst
	}
	return PartyThird
}

// entAppToClient converts an Ent OAuthApp to a systemauth Client.
func (s *EntStorage) entAppToClient(app *ent.OAuthApp) *Client {
	clientType := ClientTypeConfidential
	if app.Public {
		clientType = ClientTypePublic
	}

	client := &Client{
		ID:            app.ClientID,
		Type:          clientType,
		Name:          app.Name,
		Description:   app.Description,
		RedirectURIs:  app.RedirectUris,
		GrantTypes:    app.AllowedGrants,
		ResponseTypes: app.AllowedResponseTypes,
		Scopes:        app.AllowedScopes,
		CreatedAt:     app.CreatedAt,
		// Managed principals are opt-in per client.
		ManagedPrincipalsEnabled: app.ManagedPrincipalsEnabled,
		AllowBearerTokens:        app.AllowBearerTokens,
		Party:                    entAppParty(app),
		LogoURL:                  app.LogoURL,
		UpdatedAt:                app.UpdatedAt,
	}

	if app.BackchannelLogoutURI != nil {
		client.BackchannelLogoutURI = *app.BackchannelLogoutURI
	}

	// Convert TTLs to durations
	if app.AccessTokenTTL > 0 {
		d := accesschange.ClampAccessTokenLifetime(time.Duration(app.AccessTokenTTL) * time.Second)
		client.AccessTokenLifetime = &d
	}
	if app.RefreshTokenTTL > 0 {
		d := time.Duration(app.RefreshTokenTTL) * time.Second
		client.RefreshTokenLifetime = &d
	}
	if app.LoginTokenTTL != nil {
		d := time.Duration(*app.LoginTokenTTL) * time.Second
		client.LoginTokenTTL = &d
	}

	return client
}

// storedRequestData is the serialized form of a Fosite request.
type storedRequestData struct {
	ID                string              `json:"id,omitempty"`
	RequestedAt       time.Time           `json:"requested_at"`
	GrantedScopes     []string            `json:"granted_scopes"`
	RequestedScope    []string            `json:"requested_scope"`
	RequestedAudience []string            `json:"requested_audience,omitempty"`
	GrantedAudience   []string            `json:"granted_audience,omitempty"`
	Form              map[string][]string `json:"form"`
	Session           json.RawMessage     `json:"session,omitempty"`
}

// serializeRequest serializes a Fosite request, including its session, for
// storage.
func (s *EntStorage) serializeRequest(request oauthkit.Requester) (string, error) {
	data := storedRequestData{
		ID:                request.GetID(),
		RequestedAt:       request.GetRequestedAt(),
		GrantedScopes:     scopesToStrings(request.GetGrantedScopes()),
		RequestedScope:    scopesToStrings(request.GetRequestedScopes()),
		RequestedAudience: scopesToStrings(request.GetRequestedAudience()),
		GrantedAudience:   scopesToStrings(request.GetGrantedAudience()),
		Form:              request.GetRequestForm(),
	}
	if sess := request.GetSession(); sess != nil {
		raw, err := json.Marshal(sess)
		if err != nil {
			return "", fmt.Errorf("serializing session: %w", err)
		}
		data.Session = raw
	}

	bytes, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

// restoreRequest restores the serialized request data into req and
// hydrates session (when non-nil) with the stored session.
func (s *EntStorage) restoreRequest(data string, req *oauthkit.Request, session oauthkit.Session) error {
	if session != nil {
		req.SetSession(session)
	}
	if data == "" {
		return nil
	}
	var stored storedRequestData
	if err := json.Unmarshal([]byte(data), &stored); err != nil {
		return fmt.Errorf("decoding stored request: %w", err)
	}
	if stored.ID != "" {
		req.ID = stored.ID
	}
	if !stored.RequestedAt.IsZero() {
		req.RequestedAt = stored.RequestedAt
	}
	req.RequestedScope = stored.RequestedScope
	if len(stored.GrantedScopes) > 0 {
		req.GrantedScope = stored.GrantedScopes
	}
	req.RequestedAudience = stored.RequestedAudience
	if len(stored.GrantedAudience) > 0 {
		req.GrantedAudience = stored.GrantedAudience
	}
	for k, vals := range stored.Form {
		for _, v := range vals {
			req.Form.Add(k, v)
		}
	}
	if session != nil && len(stored.Session) > 0 && string(stored.Session) != "null" {
		if err := json.Unmarshal(stored.Session, session); err != nil {
			return fmt.Errorf("decoding stored session: %w", err)
		}
	}
	return nil
}

func scopesToStrings(scopes oauthkit.Arguments) []string {
	result := make([]string, len(scopes))
	copy(result, scopes)
	return result
}
