# IAM provisioning and access governance

An identity and access management engine in Java: an authoritative HR feed drives joiner,
mover and leaver provisioning into an LDAP directory and a SCIM target, governed by a role
model, segregation-of-duties rules and approvals, then reconciled, recertified and reported on.

No dependencies beyond the JDK and JUnit. The directory and the SCIM target are in-memory
implementations of one `TargetSystem` interface, so the whole flow runs and is tested without a
server.

```bash
gradle test                       # 52 tests
gradle run                        # the whole flow
gradle run --args="reconcile"     # one stage: feed | roles | provision | reconcile | certify | protocols | report
```

## What it does, in the order it does it

### 1. The HR feed and the lifecycle

```
November feed: 10 identities, 0 rejected
December feed: 11 identities, 0 rejected
  MOVER  P1001 (Anna Businger) department: Finance -> Procurement, jobTitle: Accounts Payable Clerk -> Buyer
  MOVER  P1003 (Carla Pfister) jobTitle: Software Engineer -> Team Lead
  LEAVER P1008 (Hugo Steiner)
  JOINER P1009 (Katja Moser)

Broken feed: 1 accepted, 5 rejected with a reason
  hr_broken.csv:3: Text 'not-a-date' could not be parsed at index 0
  hr_broken.csv:4: No enum constant iam.model.EmploymentType.ROBOT
  hr_broken.csv:5: person P2001 already defined on line 2
  hr_broken.csv:6: expected 11 fields, found 4
  hr_broken.csv:7: end date 2023-01-01 precedes start date 2024-01-01
```

A bad row is rejected with its line number, never skipped silently — a dropped leaver row means
someone keeps their access. Disappearing from the feed entirely is treated as a leaver, because
the account still exists in the target systems whatever HR thinks.

**The mover is the case most systems get wrong.** New access is granted and the old access is
never taken away, so after three transfers a person holds the combined rights of four jobs.
Here, roles come from HR attributes, so when the department changes the old role evaporates and
the plan contains the revocations:

```
P1001 (Anna Businger):
    REVOKE AD:file-share-finance  (no longer granted by any role)
    REVOKE ERP:ap-invoice-entry   (no longer granted by any role)
    GRANT  ERP:supplier-create    (granted by role model)
```

### 2. The role model

Eight roles with inheritance — `engineering-lead` extends `engineer` extends `base-employee` —
expanded to entitlements by the role engine, which refuses inheritance cycles with the path that
caused them. Rules derive roles from attributes and are therefore reversible; direct assignments
are granted by approval and survive attribute changes, which is exactly why they get
recertified.

### 3. Provisioning: plan, then apply

Planning and applying are separate so a plan can be reviewed and attached to a change record
before anything touches a production directory. Three things stop an action, and each produces a
**blocked action with a reason**, never a silent skip:

```
BLOCKED GRANT ERP:supplier-create     (HIGH risk entitlement without an approval)
BLOCKED GRANT ERP:ap-payment-release  (segregation of duties: SOD-02)
BLOCKED GRANT AD:nonexistent-group    (AD does not offer entitlement nonexistent-group)
```

The SoD check runs against **the state the plan is building**, not the state it started from.
Checking only against current access lets one run grant both halves of a conflicting pair, which
is the quiet way these controls fail. A test asserts it.

### 4. Reconciliation: what is actually out there

```
[MEDIUM] DORMANT_ACCOUNT   AD:e.vogt (P1005)   - last login 2026-05-02, over 90 days ago
[HIGH]   ORPHAN_ACCOUNT    AD:x.admin          - no owner recorded
[HIGH]   ROGUE_ENTITLEMENT ERP:a.businger      - ERP:supplier-approve is held but granted by no role and no approval
[HIGH]   ROGUE_ENTITLEMENT ERP:d.lanz          - ERP:supplier-approve is held but granted by no role and no approval
```

And the consequence of one of those rogue grants, which the provisioning engine never saw
because an administrator made it directly in the ERP:

```
[CRITICAL] SOD-01 P1001: ERP:supplier-create + ERP:supplier-approve
```

Create a supplier and approve it, and an invented supplier can be paid. A test asserts that
reconciling the engine's own output produces **zero** findings, so every finding above is a real
difference rather than noise.

### 5. Access certification

Managers confirm or revoke what their people hold. Two rules make a campaign worth running: a
reviewer may not certify their own access, and anything undecided when the campaign closes is
**revoked**, not kept. Campaigns that default to keep are why entitlements accumulate for a
decade.

```
32 items across 4 reviewers, completion before close 44%
closed: {PENDING=0, CERTIFIED=13, REVOKED=19}
19 entitlements to revoke, of which 18 were never reviewed
```

### 6. Protocols

```
SAML subject            c.pfister
valid for app           []
wrong audience          [audience [urn:app:timesheets] does not contain 'urn:app:payroll']
replayed an hour later  [assertion expired at 2026-12-17T08:30:00Z]
OIDC claims             {"iss": "...", "sub": "P1003", "aud": "urn:app:timesheets",
                         "groups": ["eng-repos", "eng-ci-admin"]}
rejected scopes         [payroll.read]
LDAP filter             (&(objectClass=groupOfNames)(cn=file-share-*)) -> 2 groups
```

* **SAML 2.0** — subject, issuer, audience, conditions and attributes, validated with bounded
  clock skew. The parser disables DTDs and external entities: a SAML parser that does not is a
  file-read primitive handed to anyone who can post to the assertion consumer endpoint, and
  there is a test that feeds it an XXE payload.
* **OIDC claim mapping** — groups are filtered to the prefixes a client is registered to see. A
  timesheet app has no business learning the finance group membership, and that filter belongs
  in the client registration rather than in a convention.
* **LDAP** — an RFC 4515 filter parser supporting and, or, not, equality, presence and prefix
  wildcards, so the directory connector is testable without a server.
* **SCIM 2.0** — the core user representation, written out for the SaaS target.

### 7. Audit and reporting

Every grant, revoke, disable, approval and blocked action is appended to an audit log with the
actor, the subject, the target and the reason. There is no remove method: a log an operator can
edit proves nothing. The run writes a self-contained HTML access report — plan, SoD violations,
reconciliation findings, certification status, who-has-what, and the full audit trail — plus the
log as CSV.

## Repository

```
src/main/java/iam/
  model/        identity, account, entitlement, role, risk
  feed/         HR feed parsing and joiner/mover/leaver detection
  policy/       role engine with inheritance, segregation-of-duties policy
  connector/    TargetSystem interface, LDAP directory, LDAP filter parser, SCIM target
  provisioning/ plan and action types, the provisioning engine
  governance/   reconciliation, access certification campaigns
  protocol/     SAML assertion parsing and validation, OIDC claim mapping
  audit/        append-only audit log
  cli/          demonstration environment, HTML report, CLI
data/           three HR extracts, one of them deliberately broken
docs/           the data model and the control flow
src/test/       52 tests
```

Java 17, Gradle, JUnit 5. CI runs the tests and the full flow on every push, and attaches the
access report.

## Scope

The identities, systems and data are invented, and the directory and SCIM target are in-memory
rather than real servers — the point was to build the engine and the controls, not to integrate
a product. There is no connector to a commercial IAM suite, no XML signature verification on
the SAML path (that needs the identity provider's certificate and belongs with the key
material), and no UI beyond the generated report.
