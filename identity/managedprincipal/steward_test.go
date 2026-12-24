package managedprincipal

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestStewardKeepsAndHandsOver follows a steward through ADR-027: it keeps
// an adult's account without an email, issues a sign-in for the person,
// attaches the address they verified, and releases the account to them.
func TestStewardKeepsAndHandsOver(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t)
	svc, _ := newService(t, db)
	steward := addHuman(t, db, "curator@example.com", true)
	colleague := addHuman(t, db, "colleague@example.com", true)
	outsider := addHuman(t, db, "outsider@example.com", true)

	id, err := svc.Create(ctx, CreateInput{DisplayName: "Photographer", ClientID: client,
		Managers: []ManagerInput{{steward, RoleSteward}}, ActorID: steward})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if roles, err := svc.ManagerRoles(ctx, steward, id); err != nil || len(roles) != 1 || roles[0] != RoleSteward {
		t.Fatalf("ManagerRoles = %v, %v; want [steward]", roles, err)
	}

	// A steward may bring in a colleague, and an outsider may not.
	if err := svc.AddManager(ctx, id, ManagerInput{colleague, RoleSteward}, steward); err != nil {
		t.Fatalf("AddManager by a steward: %v", err)
	}
	if err := svc.AddManager(ctx, id, ManagerInput{outsider, RoleSteward}, outsider); !errors.Is(err, ErrForbidden) {
		t.Fatalf("AddManager by an outsider = %v, want ErrForbidden", err)
	}

	// The person signs in once with a single-use token.
	if _, err := svc.IssueLoginToken(ctx, IssueLoginTokenInput{ManagedID: id, ClientID: client, IssuedBy: steward, SingleUse: true}); err != nil {
		t.Fatalf("IssueLoginToken by a steward: %v", err)
	}

	// Without a verified address the steward is the last word: the account
	// cannot be released or left without a manager.
	if err := svc.Release(ctx, steward, id); !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("Release without an email = %v, want ErrEmailNotVerified", err)
	}
	if err := svc.AttachVerifiedEmail(ctx, steward, id, "photographer@example.com", time.Now()); err != nil {
		t.Fatalf("AttachVerifiedEmail by a steward: %v", err)
	}
	if err := svc.Release(ctx, steward, id); err != nil {
		t.Fatalf("Release by a steward: %v", err)
	}
	if managed, err := svc.IsManaged(ctx, id); err != nil || managed {
		t.Errorf("IsManaged after release = %v, %v; want false", managed, err)
	}
	p, err := db.Principal.Get(ctx, id)
	if err != nil || !p.Capabilities["can_manage_profile"] || p.Identifier != "photographer@example.com" {
		t.Errorf("principal after release = %+v, %v", p, err)
	}
}
