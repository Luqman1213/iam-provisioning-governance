package iam.model;

import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * A business role: the bundle of entitlements a job needs.
 *
 * <p>Roles may inherit, so a team lead role adds to the engineer role instead of restating it.
 * Inheritance is resolved by the role engine, which also refuses cycles; an inheritance loop is
 * the classic way a role model starts granting everything to everyone.
 */
public final class Role {

    private final String name;
    private final String description;
    private final Set<String> entitlementKeys = new LinkedHashSet<>();
    private final Set<String> inherits = new LinkedHashSet<>();
    private final boolean birthright;

    public Role(String name, String description, boolean birthright) {
        this.name = Objects.requireNonNull(name);
        this.description = description == null ? "" : description;
        this.birthright = birthright;
    }

    public String name() {
        return name;
    }

    public String description() {
        return description;
    }

    /** A birthright role is granted to every internal employee without a request. */
    public boolean birthright() {
        return birthright;
    }

    public Role grants(String... keys) {
        entitlementKeys.addAll(java.util.List.of(keys));
        return this;
    }

    public Role inheritsFrom(String... roleNames) {
        inherits.addAll(java.util.List.of(roleNames));
        return this;
    }

    public Set<String> directEntitlements() {
        return java.util.Collections.unmodifiableSet(entitlementKeys);
    }

    public Set<String> parents() {
        return java.util.Collections.unmodifiableSet(inherits);
    }
}
