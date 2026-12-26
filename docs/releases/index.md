# Releases

Release notes, one file per version, newest first. The
[changelog](changelog.md) is generated from `CHANGELOG.json` and lists every
change with its commit.

The latest release, [v0.46.0](v0.46.0.md), runs the OAuth 2.0 server on
oauthkit and go-jose v4, which leaves no known vulnerability in the
dependencies, and adds the steward manager role. It needs no migration.

Before it, [v0.45.0](v0.45.0.md) recorded what is set to happen to a
subscription, kept the customer portal, and checked the payment provider's account.

Before it, [v0.44.0](v0.44.0.md) sold plans through Stripe Managed
Payments by default, so a deployment that takes payments sets
`billing.tax_code`, or `billing.seller: self`. It needed no migration.

[v0.43.0](v0.43.0.md) used a pure Go SQLite driver, so
nothing in SystemForge needs cgo. PostgreSQL deployments are unaffected.

Before it, [v0.42.0](v0.42.0.md) added server-side product analytics
for applications. Nothing is sent unless an application sets it up. v0.41.0 is the same code as v0.40.1 and is retracted.

Before it, [v0.40.1](v0.40.1.md) kept a halt of sign-in mail in force when it
could not be recorded, and corrected the guidance on choosing the budget.

[v0.40.0](v0.40.0.md) added a budget for the whole
deployment's sign-in mail: when it runs out, sign-in mail halts until an
operator clears it with `systemauth mail halt clear`, and the operator is
alerted by mail and a Slack or Discord webhook. It adds a table to migrate
and changes nothing without `mail.sign_in_budget`.

Before it, [v0.39.1](v0.39.1.md) fixed marketplace authorization: a
license grants access only to the organization that holds it, and removing a
member releases their seats. It needs no migration, and `AssignSeat` now
refuses principals outside the licensed organization.

Before it, [v0.39.0](v0.39.0.md) made SystemAuth refuse to start when the
database schema is behind, lets an application build its sign-in buttons from
the deployment (`GET /bff/auth/methods`), and keeps an email address from being
shown as a name. It adds no breaking change to the API and no migration, but
the `name` claim is now left out when the stored name is an address.

Before it, [v0.38.0](v0.38.0.md) stopped making a person's name from
their email address: SystemAuth asks a new account for its name, and
optionally a workspace name, before creating it, so applications receive a
real `name` claim. It adds `SignInMethods` for hosts and fixes the sign-in
methods page for gated deployments. It adds no breaking change and needs no
migration.

Before it, [v0.37.0](v0.37.0.md) signed people in with a one-time code mailed
to them, so an application can launch without waiting for an upstream
provider's app review. It added methods to `VerificationTokenStore`, which is
breaking for a host with its own store, and a database column to migrate.

Before that, [v0.36.0](v0.36.0.md) made SystemAuth's PostgreSQL pool size
configurable with `database.max_open_conns`, so it can match the database
role's connection limit.

Before that, [v0.35.0](v0.35.0.md) let the sign-up age question link to the
deployment's page explaining why it asks, with `SignupAgePage.ReasonURL`,
and [v0.34.0](v0.34.0.md) landed a sign-out where the
person signed in: `social_login.managed_signed_out_url` sent a child
signed in with a login token back to the app's sign-in page, while other
sign-outs keep `signed_out_url`. Entitlements can follow billing's free
mode with `marketplace.WithoutPayments`. It adds no breaking change.

Before it, [v0.33.0](v0.33.0.md) sold a deployment's plans from
the organization console: SystemAuth wired billing from a `billing` section
and the host's pricing spec, with a free mode, and an operator could put an
organization on a plan by hand. It adds no breaking change.

Before it, [v0.32.1](v0.32.1.md) showed the signed-in person's
name and picture in the organization console, as the applications do. It
adds no breaking change.

Before it, [v0.32.0](v0.32.0.md) let a manager replace a
managed principal's login tokens in one call, so a lost printed card is
retired and reprinted in one step. Its sign-in methods page shows what is
linked and links back to the application. It adds no breaking change.

Before it, [v0.31.0](v0.31.0.md) was a security release: only
owners manage admins, return addresses with dot segments are refused, and
logo, website and avatar URLs must be https when written; URLs already stored
are not changed. It is breaking; read its upgrade notes.

Before it, [v0.30.5](v0.30.5.md) let a signed-in person link
another provider's sign-in to their account. It adds no breaking change.

Before it, [v0.30.4](v0.30.4.md) added
`social_login.signed_out_url`, so every sign-out can land on the product's
marketing site, and links the waitlist page back to it by the product's
name. It adds no breaking change.

Before it, [v0.30.3](v0.30.3.md) styled SystemAuth's pages
with a same-origin stylesheet, in light and dark. It adds no breaking
change.

Before it, [v0.30.2](v0.30.2.md) kept a signed-out browser
signed out with a single sign-in provider: the sign-in page waits for a
click instead of redirecting. Read its upgrade notes.

Before it, [v0.30.1](v0.30.1.md) was a security fix: signing out
of an app also ends the SystemAuth login session, so the next sign-in asks
who the person is instead of resuming it. It adds no breaking change.

Before it, [v0.30.0](v0.30.0.md) wrote security events as
OCSF, one JSON object per line, through `contract/audit/ocsfaudit`, for a
security data lake or SIEM that ingests OCSF. It adds no breaking change.

Before it, [v0.29.0](v0.29.0.md) asked for consent by the
client's party, so only first-party clients skip the consent screen and
`social_login.skip_consent` no longer grants consent for every client. It
adds OIDC `prompt`, verified email through a new `mail` section, secrets
read through an omnivault vault, `systemauth org member`, and organization
slug resolution for relying parties. It is breaking; read its upgrade notes
first.

Before it, [v0.28.0](v0.28.0.md) was a security release:
SystemAuth applies layered rate limits by default, finds client addresses
with one rule that believes forwarding headers only from trusted proxies,
records structured security events, keeps stack traces, secrets and
internal error text out of logs and responses, and relying parties no
longer accept static API keys. It adds a threat model. It is breaking;
read its upgrade notes first.

Before it, [v0.27.0](v0.27.0.md) was a security release:
SystemAuth uses codes and refresh tokens once under concurrency, links
social sign-ins by email only when the provider owns the address, fails
closed on unsafe production configuration, and sets security headers on
every response; payments move onto payforge in the new `billing` package,
replacing `marketplace/stripe`. It is breaking; read its upgrade notes
first.

Before it, [v0.26.0](v0.26.0.md) added `identity/appauth`, which
assembles an application's relying party in a few lines, service accounts
for automation, and a token HMAC secret that lets refresh tokens survive a
SystemAuth restart. It is not breaking.

Before it, [v0.25.0](v0.25.0.md) let relying parties call
SystemAuth's APIs, such as the managed-principal API with `mpclient`, with
their people's DPoP-bound session tokens (`relyingparty.Client.Transport`).
It is not breaking.

Before it, [v0.24.0](v0.24.0.md) let command-line tools and
other public clients sign people in to SystemAuth and call APIs with
DPoP-bound tokens (`identity/publicclient`), with nothing to register per
person or machine. It is not breaking.

Before it, [v0.23.0](v0.23.0.md) was a security release for
resource servers that accept AI agents: `aauthrs` accepts auth tokens only
from the server entitled to issue them, binds every signature to the resource
that receives it, and gains a revocation hook. It updates aauth-go to v0.3.0.
It is breaking for resources that accept an Access Server's auth tokens; read
its upgrade notes first.

Before it, [v0.22.0](v0.22.0.md) added invite-gated sign-up:
invite codes with use limits and cohort labels, member invites from an
allowance, attribution of every account to its invite, an invite API, and
operator commands. It is not breaking; existing databases run migration
0011.

Before it, [v0.21.0](v0.21.0.md) was a security release: tokens are
DPoP-bound by default, keys and secrets rotate keeping the current and
previous value, SCIM has built-in per-tenant tokens, revocations remove graph
access before they commit, and each multi-app application gets its own
database login. It is breaking; read its upgrade guide first.

Before it, [v0.20.0](v0.20.0.md), was also a security release:
it bound tokens to the application they were issued for and SCIM
credentials to one organization, made revocation remove access everywhere,
and made authorization checks fail closed. It is breaking; read its upgrade
notes first.

Before it, [v0.19.0](v0.19.0.md) added a minimum sign-up age:
SystemAuth asks a person's birth month and year before it creates their
account and refuses anyone younger, keeping nothing about them.

Further back, [v0.18.0](v0.18.0.md) added the organization console,
served by SystemAuth under `/console`, where organizations manage their
connections, and recorded each connection's rotation mode.

Before that, [v0.17.0](v0.17.0.md) let relying-party applications
manage managed principals through an API on SystemAuth and a Go client,
required consent before anyone becomes a manager, and refused contract
operations until an application is federated. The last two are breaking;
read its upgrade notes first.

Then [v0.16.0](v0.16.0.md) added reconnecting, bindings and
per-connection grants to the connections API and renamed the connection
library from connectionforge to connectforge. The rename is breaking for
deployments that enabled connections in v0.15.0.

The release before it, [v0.15.0](v0.15.0.md), added key management through
keyforge, connections to external services, invite-only sign-up with a
waitlist, an app catalog for product switchers, and the `orgs` claim with
per-application roles in embedded SystemAuth.

Earlier, [v0.14.0](v0.14.0.md), made Principal the sole identity
root, added managed principals and a security pass over the APIs, and
completed the organization model. It is a breaking release with migrations
0002 to 0009; read its upgrade notes first.

| Version | Release date |
|---|---|
| [v0.25.0](v0.25.0.md) | 2026-10-27 |
| [v0.24.0](v0.24.0.md) | 2026-10-27 |
| [v0.23.0](v0.23.0.md) | 2026-10-27 |
| [v0.22.0](v0.22.0.md) | 2026-10-25 |
| [v0.21.0](v0.21.0.md) | 2026-10-25 |
| [v0.20.0](v0.20.0.md) | 2026-10-23 |
| [v0.19.0](v0.19.0.md) | 2026-10-22 |
| [v0.18.0](v0.18.0.md) | 2026-10-20 |
| [v0.17.0](v0.17.0.md) | 2026-10-18 |
| [v0.16.0](v0.16.0.md) | 2026-10-14 |
| [v0.15.0](v0.15.0.md) | 2026-10-13 |
| [v0.14.0](v0.14.0.md) | 2026-10-11 |
| [v0.13.0](v0.13.0.md) | 2026-10-06 |
| [v0.12.0](v0.12.0.md) | 2026-10-06 |
| [v0.11.0](v0.11.0.md) | 2026-10-02 |
| [v0.10.0](v0.10.0.md) | 2026-09-06 |
| [v0.9.0](v0.9.0.md) | 2026-08-23 |
| [v0.8.0](v0.8.0.md) | 2026-06-21 |
| [v0.7.0](v0.7.0.md) | 2026-05-10 |
| [v0.6.0](v0.6.0.md) | 2026-04-12 |
| [v0.5.0](v0.5.0.md) | 2026-04-05 |
| [v0.4.0](v0.4.0.md) | 2026-03-23 |
| [v0.3.0](v0.3.0.md) | 2026-03-14 |
| [v0.2.0](v0.2.0.md) | 2026-03-08 |
| [v0.1.0](v0.1.0.md) | 2026-02-28 |
