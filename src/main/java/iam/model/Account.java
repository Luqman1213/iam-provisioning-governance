package iam.model;

import java.time.LocalDate;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/** An account in one target system, with the entitlements it currently holds there. */
public final class Account {

    private final String system;
    private final String accountId;
    private String ownerPersonId;
    private AccountState state;
    private final Set<String> entitlements = new TreeSet<>();
    private LocalDate lastLogin;

    public Account(String system, String accountId, String ownerPersonId, AccountState state) {
        this.system = Objects.requireNonNull(system, "system");
        this.accountId = Objects.requireNonNull(accountId, "accountId");
        this.ownerPersonId = ownerPersonId;
        this.state = Objects.requireNonNull(state, "state");
    }

    public String system() {
        return system;
    }

    public String accountId() {
        return accountId;
    }

    /** Null when no identity claims the account. That account is an orphan. */
    public String ownerPersonId() {
        return ownerPersonId;
    }

    public void assignOwner(String personId) {
        this.ownerPersonId = personId;
    }

    public AccountState state() {
        return state;
    }

    public void setState(AccountState state) {
        this.state = Objects.requireNonNull(state);
    }

    public Set<String> entitlements() {
        return java.util.Collections.unmodifiableSet(entitlements);
    }

    public void grant(String entitlement) {
        entitlements.add(entitlement);
    }

    public void revoke(String entitlement) {
        entitlements.remove(entitlement);
    }

    public LocalDate lastLogin() {
        return lastLogin;
    }

    public void setLastLogin(LocalDate lastLogin) {
        this.lastLogin = lastLogin;
    }

    public boolean orphan() {
        return ownerPersonId == null || ownerPersonId.isBlank();
    }

    @Override
    public String toString() {
        return system + ":" + accountId + " [" + state + "] " + entitlements;
    }
}
