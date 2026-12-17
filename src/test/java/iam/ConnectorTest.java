package iam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import iam.connector.LdapDirectory;
import iam.connector.LdapFilterParser;
import iam.connector.ScimSystem;
import iam.model.Account;
import iam.model.AccountState;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ConnectorTest {

    private LdapDirectory ldap;

    @BeforeEach
    void setUp() {
        ldap = new LdapDirectory("AD", "ou=people,dc=example,dc=internal",
                "ou=groups,dc=example,dc=internal");
        ldap.addGroup("all-staff", "everyone").addGroup("eng-repos", "source control")
                .addGroup("file-share-finance", "finance share");
        ldap.createAccount("a.muster", "P1");
    }

    @Test
    void grantingAddsTheMemberValueOnTheGroupEntry() {
        ldap.grant("a.muster", "eng-repos");
        LdapDirectory.Entry group = ldap.entry(ldap.groupDn("eng-repos")).orElseThrow();
        assertTrue(group.attribute("member").contains(ldap.userDn("a.muster")));
        assertTrue(ldap.findAccount("a.muster").orElseThrow().entitlements().contains("eng-repos"));
    }

    @Test
    void revokingRemovesTheMemberValue() {
        ldap.grant("a.muster", "eng-repos");
        ldap.revoke("a.muster", "eng-repos");
        assertTrue(ldap.entry(ldap.groupDn("eng-repos")).orElseThrow()
                .attribute("member").isEmpty());
        assertFalse(ldap.findAccount("a.muster").orElseThrow()
                .entitlements().contains("eng-repos"));
    }

    @Test
    void disableSetsTheLockAttributeAndTheAccountState() {
        ldap.disable("a.muster");
        assertEquals(AccountState.DISABLED, ldap.findAccount("a.muster").orElseThrow().state());
        ldap.enable("a.muster");
        assertEquals(AccountState.ACTIVE, ldap.findAccount("a.muster").orElseThrow().state());
    }

    @Test
    void creatingTheSameEntryTwiceFails() {
        assertThrows(IllegalStateException.class, () -> ldap.createAccount("a.muster", "P1"));
    }

    @Test
    void grantingAnUnknownGroupFails() {
        assertThrows(IllegalStateException.class, () -> ldap.grant("a.muster", "nope"));
    }

    @Test
    void anAccountWithNoOwnerIsAnOrphan() {
        Account orphan = ldap.createAccount("x.admin", null);
        assertTrue(orphan.orphan());
        assertTrue(ldap.findAccount("x.admin").orElseThrow().orphan());
    }

    @Test
    void ldapFilterEqualityPresenceAndWildcard() {
        assertEquals(3, ldap.search("(objectClass=groupOfNames)").size());
        assertEquals(1, ldap.search("(cn=eng-repos)").size());
        assertEquals(1, ldap.search("(cn=file-share-*)").size());
        assertEquals(1, ldap.search("(uid=*)").size());
    }

    @Test
    void ldapFilterAndOrNot() {
        assertEquals(1, ldap.search("(&(objectClass=groupOfNames)(cn=all-staff))").size());
        assertEquals(2, ldap.search("(|(cn=all-staff)(cn=eng-repos))").size());
        assertEquals(2, ldap.search("(&(objectClass=groupOfNames)(!(cn=all-staff)))").size());
    }

    @Test
    void aMalformedFilterIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> LdapFilterParser.parse("(cn=a"));
        assertThrows(IllegalArgumentException.class, () -> LdapFilterParser.parse("cn=a)"));
        assertThrows(IllegalArgumentException.class, () -> LdapFilterParser.parse("(&)"));
        assertThrows(IllegalArgumentException.class, () -> LdapFilterParser.parse("(cn=a)x"));
    }

    @Test
    void scimSerialisesTheCoreUserSchema() {
        ScimSystem erp = new ScimSystem("ERP");
        erp.addGroup("gl-reporting");
        erp.createAccount("b.muster", "P2");
        erp.grant("b.muster", "gl-reporting");
        String json = erp.toScimJson("b.muster");
        assertTrue(json.contains("\"urn:ietf:params:scim:schemas:core:2.0:User\""));
        assertTrue(json.contains("\"userName\": \"b.muster\""));
        assertTrue(json.contains("\"externalId\": \"P2\""));
        assertTrue(json.contains("\"active\": true"));
        assertTrue(json.contains("gl-reporting"));
        erp.disable("b.muster");
        assertTrue(erp.toScimJson("b.muster").contains("\"active\": false"));
    }

    @Test
    void scimRefusesAGroupItDoesNotHave() {
        ScimSystem erp = new ScimSystem("ERP");
        erp.createAccount("b.muster", "P2");
        assertThrows(IllegalStateException.class, () -> erp.grant("b.muster", "unknown"));
    }
}
