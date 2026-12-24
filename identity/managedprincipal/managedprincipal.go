// Package managedprincipal manages managed principals: humans, such as
// young learners, whose accounts are created and controlled by managers
// who have a verified email (ADR-005). A principal is managed while it has
// at least one active manager relationship, whether or not it has an email
// of its own (ADR-009).
//
// The package enforces the invariants: a managed principal can be created
// only when the deployment and the requesting client both allow it, a
// principal without a verified email always has at least one active
// manager, and every manager is an active human with an email who is not
// itself managed.
package managedprincipal

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/plexusone/systemforge/identity/credential"
)

// Built-in manager roles.
const (
	// RoleGuardian has full authority: consent, deletion, billing, sign-in
	// credentials, and adding or removing other managers.
	RoleGuardian = "guardian"
	// RoleEducator has operational authority: sign-in credentials and
	// reading the profile, without deletion, billing, or consent.
	RoleEducator = "educator"
	// RoleSteward keeps an adult's account on their behalf, with their
	// consent, until they take it over by verifying an email (ADR-027). It
	// has the guardian's authority; an application may treat the two
	// differently, for example in what consent each may give.
	RoleSteward = "steward"
)

var (
	// ErrNotAllowed is returned when the deployment or the requesting
	// client does not allow managed principals.
	ErrNotAllowed = errors.New("managedprincipal: managed principals are not enabled for this client")
	// ErrDisplayNameRequired is returned when creating a managed principal
	// without a display name.
	ErrDisplayNameRequired = errors.New("managedprincipal: display name is required")
	// ErrNoManagers is returned when creating a managed principal without
	// a manager.
	ErrNoManagers = errors.New("managedprincipal: at least one manager is required")
	// ErrInvalidManager is returned when a manager is not an active human
	// with an email, or is itself managed.
	ErrInvalidManager = errors.New("managedprincipal: manager must be an active human with an email")
	// ErrInvalidRole is returned for a manager role that is not registered.
	ErrInvalidRole = errors.New("managedprincipal: unknown manager role")
	// ErrNotManaged is returned when the principal is not a human, or has
	// no active manager, for operations that apply only to managed
	// principals.
	ErrNotManaged = errors.New("managedprincipal: principal is not managed (it has no active manager)")
	// ErrLastManager is returned when removing the last active manager of
	// a principal that has no verified email. Management ends only for a
	// principal that can be reached and verified (ADR-009).
	ErrLastManager = errors.New("managedprincipal: cannot remove the last manager of a principal without a verified email")
	// ErrNotManager is returned when the acting principal is not an
	// active manager of the managed principal.
	ErrNotManager = errors.New("managedprincipal: not an active manager of this principal")
	// ErrForbidden is returned when the acting principal lacks the
	// permission an operation requires.
	ErrForbidden = errors.New("managedprincipal: forbidden")

	// ErrConsentRequired means a manager would be added without agreeing;
	// managers join by invitation or claim unless the service was built
	// with WithDirectManagerAdds.
	ErrConsentRequired = errors.New("managedprincipal: a manager must accept an invitation or redeem a claim")
	// ErrNotFound is returned when a principal or relationship does not exist.
	ErrNotFound = errors.New("managedprincipal: not found")
)

// Gate reports whether a client may create and sign in managed
// principals, and the login token lifetimes that apply to it.
// *systemauth.Server implements it: ManagedPrincipalsAllowed requires both
// the deployment setting and the client's flag, and LoginTokenPolicy
// applies the client's own default lifetime over the deployment's.
type Gate interface {
	ManagedPrincipalsAllowed(ctx context.Context, clientID string) (bool, error)
	LoginTokenPolicy(ctx context.Context, clientID string) (credential.LoginTokenPolicy, error)
}

// ManagerInput names a manager and the role it holds.
type ManagerInput struct {
	PrincipalID uuid.UUID
	Role        string
}

// CreateInput describes a managed principal to create.
type CreateInput struct {
	// ClientID is the OAuth client making the request; it must allow
	// managed principals.
	ClientID string
	// DisplayName is the name shown for the managed principal.
	DisplayName string
	// Email optionally gives the principal an address of its own. It is
	// stored unverified: it counts toward ending management only once
	// verified (VerifyEmail). Management does not depend on it (ADR-009).
	Email string
	// Managers must contain at least one manager.
	Managers []ManagerInput
	// ActorID is the principal performing the action. It must be one of the
	// managers, or a platform administrator.
	ActorID uuid.UUID
}

// Relationship is an active or inactive manager relationship.
type Relationship struct {
	ManagedPrincipalID uuid.UUID
	ManagerPrincipalID uuid.UUID
	Role               string
	Active             bool
}

// IssueLoginTokenInput describes a login token to issue for a managed
// principal.
type IssueLoginTokenInput struct {
	// ManagedID is the managed principal the token signs in.
	ManagedID uuid.UUID
	// ClientID is the OAuth client requesting the token; it must allow
	// managed principals and supplies the default lifetime.
	ClientID string
	// IssuedBy is the issuing manager.
	IssuedBy uuid.UUID
	// ExpiresAt optionally sets the expiry; it is clamped to the ceiling.
	ExpiresAt *time.Time
	// SingleUse makes the token valid for one sign-in.
	SingleUse bool
	// Name optionally labels the token, such as the card or device.
	Name string
}

// LoginTokenReplacement is the result of ReplaceLoginTokens: the new token,
// whose plain value is available only here, and how many live tokens were
// revoked.
type LoginTokenReplacement struct {
	Token   *credential.GeneratedLoginToken
	Revoked int
}
