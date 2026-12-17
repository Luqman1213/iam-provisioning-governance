package iam.connector;

import iam.model.Account;
import iam.model.AccountState;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * A SCIM 2.0 style target: users with an {@code active} flag and group memberships, serialised
 * to and from the SCIM user representation.
 *
 * <p>SCIM is how most SaaS targets are provisioned, so the connector writes the JSON rather
 * than pretending the protocol does not exist. The serialiser is hand-written to keep the
 * project dependency-free.
 */
public final class ScimSystem implements TargetSystem {

    private final String name;
    private final Map<String, Account> users = new LinkedHashMap<>();
    private final Set<String> groups = new LinkedHashSet<>();

    public ScimSystem(String name) {
        this.name = name;
    }

    @Override
    public String name() {
        return name;
    }

    public ScimSystem addGroup(String group) {
        groups.add(group);
        return this;
    }

    @Override
    public Collection<Account> readAccounts() {
        return List.copyOf(users.values());
    }

    @Override
    public Optional<Account> findAccount(String accountId) {
        return Optional.ofNullable(users.get(accountId));
    }

    @Override
    public Account createAccount(String accountId, String ownerPersonId) {
        if (users.containsKey(accountId)) {
            throw new IllegalStateException("user already exists: " + accountId);
        }
        Account account = new Account(name, accountId, ownerPersonId, AccountState.ACTIVE);
        users.put(accountId, account);
        return account;
    }

    @Override
    public void grant(String accountId, String entitlement) {
        if (!groups.contains(entitlement)) {
            throw new IllegalStateException(name + " has no group " + entitlement);
        }
        require(accountId).grant(entitlement);
    }

    @Override
    public void revoke(String accountId, String entitlement) {
        require(accountId).revoke(entitlement);
    }

    @Override
    public void disable(String accountId) {
        require(accountId).setState(AccountState.DISABLED);
    }

    @Override
    public void enable(String accountId) {
        require(accountId).setState(AccountState.ACTIVE);
    }

    @Override
    public Collection<String> availableEntitlements() {
        return List.copyOf(groups);
    }

    private Account require(String accountId) {
        Account account = users.get(accountId);
        if (account == null) {
            throw new IllegalStateException("no such user: " + accountId);
        }
        return account;
    }

    /** The SCIM 2.0 core user representation for one account. */
    public String toScimJson(String accountId) {
        Account account = require(accountId);
        StringBuilder sb = new StringBuilder();
        sb.append("{\n  \"schemas\": [\"urn:ietf:params:scim:schemas:core:2.0:User\"],\n");
        sb.append("  \"id\": \"").append(escape(account.accountId())).append("\",\n");
        sb.append("  \"userName\": \"").append(escape(account.accountId())).append("\",\n");
        sb.append("  \"externalId\": ")
                .append(account.ownerPersonId() == null ? "null"
                        : "\"" + escape(account.ownerPersonId()) + "\"").append(",\n");
        sb.append("  \"active\": ").append(account.state() == AccountState.ACTIVE).append(",\n");
        sb.append("  \"groups\": [");
        List<String> parts = new ArrayList<>();
        for (String group : account.entitlements()) {
            parts.add("\n    {\"value\": \"" + escape(group) + "\", \"display\": \""
                    + escape(group) + "\"}");
        }
        sb.append(String.join(",", parts));
        sb.append(parts.isEmpty() ? "]" : "\n  ]").append("\n}");
        return sb.toString();
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
