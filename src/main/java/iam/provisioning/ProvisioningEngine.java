package iam.provisioning;

import iam.audit.AuditLog;
import iam.connector.TargetSystem;
import iam.model.Account;
import iam.model.AccountState;
import iam.model.Entitlement;
import iam.model.Identity;
import iam.policy.RoleEngine;
import iam.policy.SodPolicy;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Computes the provisioning plan and applies it.
 *
 * <p>Plan and apply are separate on purpose. A plan can be reviewed, diffed against the last
 * run and attached to a change record before anything is written to a production directory,
 * which is what makes the engine safe to run unattended.
 *
 * <p>Three things stop an action before it reaches a target: an entitlement the system does not
 * offer, a grant that would create a segregation-of-duties violation, and a high-risk
 * entitlement with no approval. Each produces a blocked action with a reason, never a silent
 * skip.
 */
public final class ProvisioningEngine {

    private final RoleEngine roleEngine;
    private final SodPolicy sod;
    private final Map<String, Entitlement> catalogue = new LinkedHashMap<>();
    private final Map<String, TargetSystem> systems = new LinkedHashMap<>();
    private final Set<String> approvals = new LinkedHashSet<>();
    private final AuditLog audit;

    public ProvisioningEngine(RoleEngine roleEngine, SodPolicy sod, AuditLog audit) {
        this.roleEngine = roleEngine;
        this.sod = sod;
        this.audit = audit;
    }

    public ProvisioningEngine register(TargetSystem system) {
        systems.put(system.name(), system);
        return this;
    }

    public ProvisioningEngine catalogue(Entitlement entitlement) {
        catalogue.put(entitlement.key(), entitlement);
        return this;
    }

    /** Records an approval for one person and one entitlement. */
    public ProvisioningEngine approve(String personId, String entitlementKey, String approver) {
        approvals.add(personId + "|" + entitlementKey);
        audit.record(approver, "APPROVE", personId, entitlementKey, "approval granted");
        return this;
    }

    public Optional<Entitlement> describe(String key) {
        return Optional.ofNullable(catalogue.get(key));
    }

    /** What the identity should have, derived from roles. Keys are {@code system:name}. */
    public Set<String> targetEntitlements(Identity identity, LocalDate asOf) {
        return roleEngine.entitlementsOf(roleEngine.rolesFor(identity, asOf));
    }

    /** What the identity actually has, read from the connected systems. */
    public Set<String> currentEntitlements(Identity identity) {
        Set<String> held = new TreeSet<>();
        for (TargetSystem system : systems.values()) {
            for (Account account : system.readAccounts()) {
                if (identity.personId().equals(account.ownerPersonId())
                        && account.state() == AccountState.ACTIVE) {
                    account.entitlements().forEach(e -> held.add(system.name() + ":" + e));
                }
            }
        }
        return held;
    }

    public Plan plan(Identity identity, LocalDate asOf) {
        Plan plan = new Plan(identity, asOf);
        boolean active = identity.activeOn(asOf);
        Set<String> target = active ? targetEntitlements(identity, asOf) : Set.of();
        Set<String> current = currentEntitlements(identity);

        for (TargetSystem system : systems.values()) {
            boolean needsAccount = active && target.stream()
                    .anyMatch(k -> k.startsWith(system.name() + ":"));
            Optional<Account> existing = system.readAccounts().stream()
                    .filter(a -> identity.personId().equals(a.ownerPersonId()))
                    .findFirst();
            if (needsAccount && existing.isEmpty()) {
                plan.add(Action.create(system.name(), identity.uid(), identity.personId()));
            } else if (existing.isPresent()) {
                Account account = existing.get();
                if (!active && account.state() == AccountState.ACTIVE) {
                    plan.add(Action.disable(system.name(), account.accountId()));
                } else if (active && needsAccount && account.state() == AccountState.DISABLED) {
                    plan.add(Action.enable(system.name(), account.accountId()));
                }
            }
        }

        Set<String> toGrant = new TreeSet<>(target);
        toGrant.removeAll(current);
        Set<String> toRevoke = new TreeSet<>(current);
        toRevoke.removeAll(target);

        // The conflict check runs against the state the plan is building, not the state it
        // started from. Checking only against current access lets a single run grant both
        // halves of a conflicting pair, which is the subtle way SoD controls fail.
        Set<String> projected = new TreeSet<>(current);
        projected.removeAll(toRevoke);
        for (String key : toGrant) {
            Action action = grantAction(identity, key, projected);
            if (!action.blocked()) {
                projected.add(key);
            }
            plan.add(action);
        }
        for (String key : toRevoke) {
            plan.add(Action.revoke(systemOf(key), accountFor(identity, systemOf(key)), key,
                    active ? "no longer granted by any role" : "identity is not active"));
        }
        return plan;
    }

    private Action grantAction(Identity identity, String key, Set<String> current) {
        String system = systemOf(key);
        String name = nameOf(key);
        String accountId = accountFor(identity, system);
        TargetSystem target = systems.get(system);
        if (target == null) {
            return Action.blocked(system, accountId, key, "no connector for system " + system);
        }
        if (!target.availableEntitlements().contains(name)) {
            return Action.blocked(system, accountId, key,
                    system + " does not offer entitlement " + name);
        }
        Entitlement entitlement = catalogue.get(key);
        if (entitlement == null) {
            return Action.blocked(system, accountId, key, "entitlement is not in the catalogue");
        }
        List<SodPolicy.Violation> conflicts = sod.wouldViolate(identity.personId(), current, key);
        List<SodPolicy.Violation> unmitigated = new ArrayList<>(conflicts);
        unmitigated.removeIf(SodPolicy.Violation::mitigated);
        if (!unmitigated.isEmpty()) {
            return Action.blocked(system, accountId, key,
                    "segregation of duties: " + unmitigated.get(0).rule().id());
        }
        if (entitlement.requiresApproval()
                && !approvals.contains(identity.personId() + "|" + key)) {
            return Action.blocked(system, accountId, key,
                    entitlement.riskLevel() + " risk entitlement without an approval");
        }
        return Action.grant(system, accountId, key);
    }

    /** Applies a plan. Blocked actions are reported, never executed. */
    public List<String> apply(Plan plan, String actor) {
        List<String> applied = new ArrayList<>();
        for (Action action : plan.actions()) {
            TargetSystem system = systems.get(action.system());
            if (action.blocked()) {
                audit.record(actor, "BLOCKED", plan.identity().personId(),
                        action.entitlementKey(), action.reason());
                continue;
            }
            switch (action.type()) {
                case CREATE_ACCOUNT -> system.createAccount(action.accountId(),
                        plan.identity().personId());
                case ENABLE_ACCOUNT -> system.enable(action.accountId());
                case DISABLE_ACCOUNT -> system.disable(action.accountId());
                case GRANT -> system.grant(action.accountId(), nameOf(action.entitlementKey()));
                case REVOKE -> system.revoke(action.accountId(), nameOf(action.entitlementKey()));
            }
            audit.record(actor, action.type().name(), plan.identity().personId(),
                    action.entitlementKey() == null ? action.system() + ":" + action.accountId()
                            : action.entitlementKey(),
                    action.reason());
            applied.add(action.toString());
        }
        return applied;
    }

    private String accountFor(Identity identity, String system) {
        TargetSystem target = systems.get(system);
        if (target == null) {
            return identity.uid();
        }
        return target.readAccounts().stream()
                .filter(a -> identity.personId().equals(a.ownerPersonId()))
                .map(Account::accountId)
                .findFirst()
                .orElse(identity.uid());
    }

    public static String systemOf(String entitlementKey) {
        int colon = entitlementKey.indexOf(':');
        if (colon < 0) {
            throw new IllegalArgumentException(
                    "entitlement key must be system:name, got " + entitlementKey);
        }
        return entitlementKey.substring(0, colon);
    }

    public static String nameOf(String entitlementKey) {
        return entitlementKey.substring(entitlementKey.indexOf(':') + 1);
    }

    public Map<String, TargetSystem> systems() {
        return Map.copyOf(systems);
    }
}
