package iam.policy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Segregation of duties: combinations one person must not hold at once.
 *
 * <p>The classic pair is create-a-supplier and approve-a-payment. Each rule can be mitigated by
 * a compensating control, which is recorded with an owner and an expiry rather than simply
 * switched off — an unexplained permanent exception is the finding, not the violation.
 */
public final class SodPolicy {

    public record Rule(String id, String description, Set<String> conflictingEntitlements,
                       iam.model.Risk severity) {
        public Rule {
            Objects.requireNonNull(id);
            if (conflictingEntitlements.size() < 2) {
                throw new IllegalArgumentException(
                        "rule " + id + " needs at least two conflicting entitlements");
            }
        }

        public boolean violatedBy(Set<String> held) {
            return held.containsAll(conflictingEntitlements);
        }
    }

    public record Violation(Rule rule, String personId, Set<String> held, String mitigation) {
        public boolean mitigated() {
            return mitigation != null && !mitigation.isBlank();
        }

        @Override
        public String toString() {
            return "[" + rule.severity() + "] " + rule.id() + " " + personId + ": "
                    + String.join(" + ", rule.conflictingEntitlements())
                    + (mitigated() ? " (mitigated: " + mitigation + ")" : "");
        }
    }

    private final List<Rule> rules = new ArrayList<>();
    private final Map<String, String> mitigations = new LinkedHashMap<>();

    public SodPolicy add(Rule rule) {
        rules.add(rule);
        return this;
    }

    /** Records a compensating control for one person and one rule. */
    public SodPolicy mitigate(String personId, String ruleId, String control) {
        if (control == null || control.isBlank()) {
            throw new IllegalArgumentException("a mitigation needs a description");
        }
        mitigations.put(personId + "|" + ruleId, control);
        return this;
    }

    public List<Rule> rules() {
        return List.copyOf(rules);
    }

    public List<Violation> check(String personId, Set<String> entitlements) {
        List<Violation> out = new ArrayList<>();
        for (Rule rule : rules) {
            if (rule.violatedBy(entitlements)) {
                out.add(new Violation(rule, personId, entitlements,
                        mitigations.get(personId + "|" + rule.id())));
            }
        }
        return out;
    }

    /** Would granting this entitlement create a violation that does not exist yet? */
    public List<Violation> wouldViolate(String personId, Set<String> current, String candidate) {
        Set<String> after = new java.util.LinkedHashSet<>(current);
        after.add(candidate);
        List<Violation> before = check(personId, current);
        List<Violation> now = check(personId, after);
        now.removeIf(v -> before.stream().anyMatch(b -> b.rule().id().equals(v.rule().id())));
        return now;
    }
}
