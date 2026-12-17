package iam.governance;

import iam.connector.TargetSystem;
import iam.model.Account;
import iam.model.AccountState;
import iam.model.Identity;
import iam.policy.RoleEngine;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Compares what the target systems hold against what the identity store says they should.
 *
 * <p>Four findings, in the order an auditor asks for them:
 * <ul>
 *   <li><b>Orphan account</b> — no identity owns it. Nobody is responsible and nobody reviews it.</li>
 *   <li><b>Account for a leaver</b> — the identity is inactive but the account is still enabled.</li>
 *   <li><b>Rogue entitlement</b> — held in the target but granted by no role and no approval,
 *       which means it was granted directly in the system, bypassing the process.</li>
 *   <li><b>Dormant account</b> — active, but unused for longer than the threshold.</li>
 * </ul>
 */
public final class Reconciler {

    public enum Kind { ORPHAN_ACCOUNT, LEAVER_ACCOUNT_ACTIVE, ROGUE_ENTITLEMENT, DORMANT_ACCOUNT }

    public record Finding(Kind kind, String system, String accountId, String personId,
                          String detail, iam.model.Risk severity) {
        @Override
        public String toString() {
            return "[" + severity + "] " + kind + " " + system + ":" + accountId
                    + (personId == null ? "" : " (" + personId + ")") + " - " + detail;
        }
    }

    private final RoleEngine roleEngine;
    private final int dormantDays;

    public Reconciler(RoleEngine roleEngine, int dormantDays) {
        this.roleEngine = roleEngine;
        this.dormantDays = dormantDays;
    }

    public List<Finding> reconcile(List<Identity> identities, List<TargetSystem> systems,
                                   Set<String> approvedDirectGrants, LocalDate asOf) {
        Map<String, Identity> byId = new LinkedHashMap<>();
        identities.forEach(i -> byId.put(i.personId(), i));
        List<Finding> findings = new ArrayList<>();

        for (TargetSystem system : systems) {
            for (Account account : system.readAccounts()) {
                if (account.state() == AccountState.DELETED) {
                    continue;
                }
                Identity owner = account.orphan() ? null : byId.get(account.ownerPersonId());
                if (owner == null) {
                    findings.add(new Finding(Kind.ORPHAN_ACCOUNT, system.name(),
                            account.accountId(), account.ownerPersonId(),
                            account.orphan() ? "no owner recorded"
                                    : "owner " + account.ownerPersonId() + " is not in the HR feed",
                            iam.model.Risk.HIGH));
                    continue;
                }
                if (!owner.activeOn(asOf) && account.state() == AccountState.ACTIVE) {
                    findings.add(new Finding(Kind.LEAVER_ACCOUNT_ACTIVE, system.name(),
                            account.accountId(), owner.personId(),
                            "identity ended " + owner.endDate() + " and the account is still active",
                            iam.model.Risk.CRITICAL));
                }
                Set<String> expected = roleEngine.entitlementsOf(
                        roleEngine.rolesFor(owner, asOf));
                for (String held : account.entitlements()) {
                    String key = system.name() + ":" + held;
                    if (!expected.contains(key) && !approvedDirectGrants.contains(key)
                            && !approvedDirectGrants.contains(owner.personId() + "|" + key)) {
                        findings.add(new Finding(Kind.ROGUE_ENTITLEMENT, system.name(),
                                account.accountId(), owner.personId(),
                                key + " is held but granted by no role and no approval",
                                iam.model.Risk.HIGH));
                    }
                }
                if (account.state() == AccountState.ACTIVE && account.lastLogin() != null
                        && account.lastLogin().plusDays(dormantDays).isBefore(asOf)) {
                    findings.add(new Finding(Kind.DORMANT_ACCOUNT, system.name(),
                            account.accountId(), owner.personId(),
                            "last login " + account.lastLogin() + ", over " + dormantDays + " days ago",
                            iam.model.Risk.MEDIUM));
                }
            }
        }
        return findings;
    }
}
