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
 * An in-memory LDAP directory: entries with a DN, object classes, attributes and group
 * membership, addressable with an RFC 4515 filter.
 *
 * <p>Group membership is stored on the group entry as {@code member}, as a real directory does,
 * and the account's entitlement view is derived from it. Keeping the two in step is where
 * directory connectors usually leak: revoking the entitlement must remove the member value, not
 * just forget it locally.
 */
public final class LdapDirectory implements TargetSystem {

    public record Entry(String dn, Set<String> objectClasses, Map<String, Set<String>> attributes) {
        public Set<String> attribute(String name) {
            return attributes.getOrDefault(name.toLowerCase(), Set.of());
        }
    }

    private final String name;
    private final String userBase;
    private final String groupBase;
    private final Map<String, Entry> entries = new LinkedHashMap<>();

    public LdapDirectory(String name, String userBase, String groupBase) {
        this.name = name;
        this.userBase = userBase;
        this.groupBase = groupBase;
    }

    @Override
    public String name() {
        return name;
    }

    public String userDn(String uid) {
        return "uid=" + uid + "," + userBase;
    }

    public String groupDn(String cn) {
        return "cn=" + cn + "," + groupBase;
    }

    public LdapDirectory addGroup(String cn, String description) {
        entries.put(groupDn(cn).toLowerCase(), new Entry(groupDn(cn),
                new LinkedHashSet<>(List.of("top", "groupOfNames")),
                new LinkedHashMap<>(Map.of(
                        "cn", new LinkedHashSet<>(List.of(cn)),
                        "description", new LinkedHashSet<>(List.of(description)),
                        "member", new LinkedHashSet<>()))));
        return this;
    }

    /** Records a login timestamp on the directory entry, where dormancy reporting reads it. */
    public void recordLogin(String uid, java.time.LocalDate when) {
        Entry entry = entry(userDn(uid)).orElseThrow(
                () -> new IllegalStateException("no such entry: " + userDn(uid)));
        entry.attributes().put("lastlogintime",
                new LinkedHashSet<>(List.of(when.toString())));
    }

    public Optional<Entry> entry(String dn) {
        return Optional.ofNullable(entries.get(dn.toLowerCase()));
    }

    public Collection<Entry> entries() {
        return List.copyOf(entries.values());
    }

    /** Minimal RFC 4515 search: (attr=value), (&(..)(..)), (|(..)(..)), (!(..)), and attr=*. */
    public List<Entry> search(String filter) {
        LdapFilterParser.Node node = LdapFilterParser.parse(filter);
        List<Entry> out = new ArrayList<>();
        for (Entry entry : entries.values()) {
            if (node.matches(entry)) {
                out.add(entry);
            }
        }
        return out;
    }

    @Override
    public Collection<Account> readAccounts() {
        List<Account> accounts = new ArrayList<>();
        for (Entry entry : entries.values()) {
            if (!entry.objectClasses().contains("inetOrgPerson")) {
                continue;
            }
            String uid = first(entry.attribute("uid"));
            Account account = new Account(name, uid, first(entry.attribute("employeenumber")),
                    "TRUE".equalsIgnoreCase(first(entry.attribute("nsaccountlock")))
                            ? AccountState.DISABLED : AccountState.ACTIVE);
            for (Entry group : entries.values()) {
                if (group.objectClasses().contains("groupOfNames")
                        && group.attribute("member").stream()
                                .anyMatch(m -> m.equalsIgnoreCase(entry.dn()))) {
                    account.grant(first(group.attribute("cn")));
                }
            }
            String lastLogin = first(entry.attribute("lastlogintime"));
            if (lastLogin != null) {
                account.setLastLogin(java.time.LocalDate.parse(lastLogin));
            }
            accounts.add(account);
        }
        return accounts;
    }

    @Override
    public Optional<Account> findAccount(String accountId) {
        return readAccounts().stream().filter(a -> a.accountId().equals(accountId)).findFirst();
    }

    @Override
    public Account createAccount(String accountId, String ownerPersonId) {
        String dn = userDn(accountId);
        if (entries.containsKey(dn.toLowerCase())) {
            throw new IllegalStateException("entry already exists: " + dn);
        }
        Map<String, Set<String>> attributes = new LinkedHashMap<>();
        attributes.put("uid", new LinkedHashSet<>(List.of(accountId)));
        attributes.put("employeenumber", new LinkedHashSet<>(
                ownerPersonId == null ? List.of() : List.of(ownerPersonId)));
        attributes.put("nsaccountlock", new LinkedHashSet<>(List.of("FALSE")));
        entries.put(dn.toLowerCase(), new Entry(dn,
                new LinkedHashSet<>(List.of("top", "person", "inetOrgPerson")), attributes));
        return new Account(name, accountId, ownerPersonId, AccountState.ACTIVE);
    }

    @Override
    public void grant(String accountId, String entitlement) {
        requireGroup(entitlement).attributes().get("member").add(userDn(accountId));
    }

    @Override
    public void revoke(String accountId, String entitlement) {
        Set<String> members = requireGroup(entitlement).attributes().get("member");
        members.removeIf(m -> m.equalsIgnoreCase(userDn(accountId)));
    }

    @Override
    public void disable(String accountId) {
        setLock(accountId, "TRUE");
    }

    @Override
    public void enable(String accountId) {
        setLock(accountId, "FALSE");
    }

    @Override
    public Collection<String> availableEntitlements() {
        List<String> groups = new ArrayList<>();
        entries.values().stream()
                .filter(e -> e.objectClasses().contains("groupOfNames"))
                .forEach(e -> groups.add(first(e.attribute("cn"))));
        return groups;
    }

    private void setLock(String accountId, String value) {
        Entry entry = entry(userDn(accountId)).orElseThrow(
                () -> new IllegalStateException("no such entry: " + userDn(accountId)));
        entry.attributes().put("nsaccountlock", new LinkedHashSet<>(List.of(value)));
    }

    private Entry requireGroup(String cn) {
        return entry(groupDn(cn)).orElseThrow(
                () -> new IllegalStateException("no such group: " + groupDn(cn)));
    }

    private static String first(Set<String> values) {
        return values.isEmpty() ? null : values.iterator().next();
    }
}
