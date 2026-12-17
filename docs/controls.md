# The controls, and what each one is for

| Control | Where | Stops |
|---|---|---|
| Catalogue check | provisioning | granting something no system offers, or that nobody rated for risk |
| Approval | provisioning | high and critical entitlements arriving without a decision |
| Segregation of duties | provisioning and reconciliation | one person holding a toxic combination |
| Reconciliation | scheduled | access that appeared without going through provisioning |
| Certification | quarterly to yearly by risk | access that was justified once and never since |
| Audit log | everywhere | the question "who gave them that, and when" |

## Segregation of duties

Three rules in the demonstration environment:

| Rule | Combination | Why |
|---|---|---|
| SOD-01 | create a supplier + approve a supplier | an invented supplier can be paid |
| SOD-02 | enter an invoice + release the payment | self-payment |
| SOD-03 | directory administration + release payments | defeats every other control |

Two properties matter more than the rules themselves.

**The check runs against the projected state.** When a plan grants several entitlements, each
candidate is checked against what the plan has already decided to grant, not only against what
the person held before the run. Checking against the starting state lets a single run grant
both halves of a pair — the plan is internally consistent, each individual grant looks fine,
and the control silently fails. There is a test for exactly this.

**A mitigation is recorded, not a switch.** `sod.mitigate(person, rule, control)` requires a
description. The violation still appears in every report, marked with its compensating control.
An exception with an owner and a reason is a decision; an exception that makes the finding
disappear is a hole.

## What reconciliation catches that provisioning cannot

Provisioning only knows about changes it made. Everything below arrives some other way — an
administrator in a hurry, a migration script, a system that predates the IAM programme:

* an account with no identity behind it,
* an account still enabled for someone who left,
* an entitlement held but granted by no role and no approval,
* an account that nobody has logged into for ninety days.

The test that matters here is the negative one: reconciling the engine's **own** output must
produce zero findings. Without it, a reconciler that reports everything looks just as good as
one that reports the right things.
