# ADR-027: A Steward Manager Role for Adults Whose Accounts Are Kept for Them

**Status:** Accepted
**Deciders:** @grokify
**Relates to:** ADR-005 (managed principals and manager relationships), ADR-009 (management is a relationship)
**Amends:** ADR-005 (built-in manager roles)

## Context

ADR-005 gave managed principals two built-in manager roles, `guardian` and
`educator`, for people who cannot hold an account of their own yet, such as
young learners. Applications also keep accounts for adults who have agreed
to it but have not signed up: a collector, photographer or author whose work
an application shows, with their permission, before they join. The
application needs the account to be real (its content belongs to the person,
and the person can take it over without anything being moved), and it needs
staff to act on it meanwhile.

A guardian has the authority this takes, but the word records a
relationship that is not true of an adult, and applications use the role to
decide what consent a manager may give: a guardian may consent for a minor,
while staff keeping an adult's account may act only within what the person
agreed to. An application-defined role registered with `WithRoles` does not
serve either: the role-based provider grants it no platform permission, so
it can neither issue the sign-in that hands the account over nor release it.

## Decision

1. **A third built-in role, `steward`.** A steward keeps an adult's account
   on their behalf, with their consent, until they take it over. It is
   `authz.ManagerRoleSteward` and `managedprincipal.RoleSteward`, registered
   by default, and a relation on `principal` in the base SpiceDB schema.
2. **A steward holds the guardian's platform permissions:**
   `manage_account`, `manage_credentials`, `view_profile` and
   `manage_managers`. Handing an account over needs all four: attaching the
   person's verified address (`manage_account`), issuing the single-use
   sign-in they verify it with (`manage_credentials`) and releasing the
   account (`manage_managers`). Bringing in a colleague as a second steward
   is the same permission.
3. **The role names the relationship, not more authority.** The platform
   treats a steward and a guardian alike. An application that distinguishes
   them, for example in what consent each may give or in how it describes
   the account to others, does so in its own authorization vocabulary
   (ADR-009 decision 7).
4. **Nothing else changes.** A steward is a manager under every ADR-005 and
   ADR-009 invariant: a human with an email who is not managed themselves,
   and management ends only once the person's address is verified. A claim
   code still makes its redeemer a guardian; an application that wants a
   second steward adds one directly.

## Consequences

- Applications can keep accounts for consenting adults through the same
  managed-principal path as learners, and hand them over with `Release`.
- Deployments that write the base schema to SpiceDB must write it again for
  the new relation; existing relationships are unaffected.
- `RunManagerRelationTests` checks the steward's permissions in every
  provider, and the schema parity test keeps `ManagerRolePermissions` equal
  to the schema.
