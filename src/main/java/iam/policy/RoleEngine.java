package iam.policy;

import iam.model.EmploymentType;
import iam.model.Identity;
import iam.model.Role;
import java.time.LocalDate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Works out which roles an identity should hold, and expands them to entitlements.
 *
 * <p>Two mechanisms, deliberately separate:
 * <ul>
 *   <li><b>Rules</b> derive roles from HR attributes. These are automatic and reversible: when
 *       the attribute changes, the role goes away. This is what makes a mover event safe.</li>
 *   <li><b>Direct assignments</b> are granted by request and approval. They survive attribute
 *       changes, which is exactly why they must be recertified.</li>
 * </ul>
 */
public final class RoleEngine {

    public record Rule(String name, Predicate<Identity> matches, String roleName) {
    }

    private final Map<String, Role> roles = new LinkedHashMap<>();
    private final List<Rule> rules = new ArrayList<>();

    public RoleEngine define(Role role) {
        if (roles.containsKey(role.name())) {
            throw new IllegalArgumentException("role " + role.name() + " is already defined");
        }
        roles.put(role.name(), role);
        return this;
    }

    public RoleEngine rule(String name, Predicate<Identity> matches, String roleName) {
        rules.add(new Rule(name, matches, roleName));
        return this;
    }

    public Role role(String name) {
        Role role = roles.get(name);
        if (role == null) {
            throw new IllegalArgumentException("unknown role " + name);
        }
        return role;
    }

    public Set<String> roleNames() {
        return java.util.Collections.unmodifiableSet(roles.keySet());
    }

    /** Roles the rules give this identity, plus birthright roles for internal employees. */
    public Set<String> rolesFor(Identity identity, LocalDate asOf) {
        Set<String> out = new LinkedHashSet<>();
        if (!identity.activeOn(asOf)) {
            return out;
        }
        if (identity.employmentType() == EmploymentType.EMPLOYEE) {
            roles.values().stream().filter(Role::birthright).forEach(r -> out.add(r.name()));
        }
        for (Rule rule : rules) {
            if (rule.matches().test(identity)) {
                if (!roles.containsKey(rule.roleName())) {
                    throw new IllegalStateException(
                            "rule '" + rule.name() + "' grants unknown role " + rule.roleName());
                }
                out.add(rule.roleName());
            }
        }
        return out;
    }

    /** Expands roles to entitlement keys, following inheritance and refusing cycles. */
    public Set<String> entitlementsOf(Set<String> roleNames) {
        Set<String> result = new LinkedHashSet<>();
        Set<String> visited = new LinkedHashSet<>();
        Deque<String> stack = new ArrayDeque<>();
        for (String name : roleNames) {
            expand(name, result, visited, stack);
        }
        return result;
    }

    private void expand(String name, Set<String> result, Set<String> visited, Deque<String> path) {
        if (path.contains(name)) {
            List<String> cycle = new ArrayList<>(path);
            cycle.add(name);
            throw new IllegalStateException("role inheritance cycle: " + String.join(" -> ", cycle));
        }
        if (!visited.add(name)) {
            return;
        }
        Role role = role(name);
        path.push(name);
        for (String parent : role.parents()) {
            expand(parent, result, visited, path);
        }
        path.pop();
        result.addAll(role.directEntitlements());
    }

    /** Validates the role model itself: unknown parents, unknown roles in rules, cycles. */
    public List<String> validate() {
        List<String> problems = new ArrayList<>();
        for (Role role : roles.values()) {
            for (String parent : role.parents()) {
                if (!roles.containsKey(parent)) {
                    problems.add(role.name() + " inherits unknown role " + parent);
                }
            }
        }
        for (Rule rule : rules) {
            if (!roles.containsKey(rule.roleName())) {
                problems.add("rule '" + rule.name() + "' grants unknown role " + rule.roleName());
            }
        }
        for (String name : roles.keySet()) {
            try {
                entitlementsOf(Set.of(name));
            } catch (IllegalStateException | IllegalArgumentException e) {
                // A cycle (IllegalStateException) or an unknown parent reached during expansion
                // (IllegalArgumentException) is a model problem to report, not an error to throw:
                // validate() exists so the whole model can be checked in one pass.
                if (!problems.contains(e.getMessage())) {
                    problems.add(e.getMessage());
                }
            }
        }
        return problems;
    }
}
