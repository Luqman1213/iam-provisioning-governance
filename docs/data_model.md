# Data model and control flow

```
HR feed (authoritative)
   |
   v
Identity ──rules──> Role ──inheritance──> Entitlement
   |                                          |
   |                                          v
   |                        ProvisioningEngine.plan()  ── blocked by ──> catalogue check
   |                                          |                          SoD check
   |                                          |                          approval check
   |                                          v
   |                        ProvisioningEngine.apply() ──> TargetSystem (LDAP, SCIM)
   |                                          |                  |
   |                                          v                  v
   |                                     AuditLog            Account + entitlements
   |                                                             |
   +────────────────> Reconciler <───────────────────────────────+
                           |
                           v
                   Findings, SoD violations, certification campaign, report
```

## Why the pieces are separated this way

**Identity is authoritative, accounts are derived.** An account that outlives its identity is an
orphan: nobody owns it, nobody reviews it, and it is the first finding in every access audit.
The reconciler therefore starts from accounts and looks for an identity, not the other way round.

**Account state has three values, not two.** A leaver's account is disabled immediately and
deleted only after the retention period. Deleting at once destroys the audit trail and breaks
the ownership of whatever that account created.

**Roles come from rules; exceptions come from approvals.** A rule-derived role disappears when
the attribute changes, which is what makes a mover safe. An approved direct grant does not,
which is why it is the thing recertification exists to catch.

**Entitlement risk drives three different controls.** It decides whether an approval is needed
before provisioning, how often the entitlement is recertified, and how a finding about it is
ranked. One field, three consequences, so the risk rating is worth arguing about once.

## Keys

An entitlement key is `system:name` — `AD:eng-repos`, `ERP:ap-payment-release`. One namespace
across the role model, the SoD rules, the catalogue and the reconciler, so a rule written once
means the same thing everywhere. The connector splits the key and never sees the prefix.
