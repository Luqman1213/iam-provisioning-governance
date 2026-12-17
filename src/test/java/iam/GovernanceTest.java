package iam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import iam.cli.Environment;
import iam.feed.HrFeed;
import iam.governance.Campaign;
import iam.governance.Reconciler;
import iam.model.Identity;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class GovernanceTest {

    private static final LocalDate AS_OF = LocalDate.of(2026, 12, 17);
    private static final Path DATA = Path.of("data");

    private static List<Identity> december() throws IOException {
        return HrFeed.read(DATA.resolve("hr_2026_12.csv")).identities();
    }

    private Environment provisioned(List<Identity> identities) {
        Environment env = new Environment();
        env.provisioning.approve("P1005", "AD:domain-admins", "P1901");
        env.provisioning.approve("P1003", "AD:eng-ci-admin", "P1901");
        identities.forEach(i -> env.provisioning.apply(env.provisioning.plan(i, AS_OF), "svc"));
        return env;
    }

    @Test
    void aCleanEstateProducesNoFindings() throws IOException {
        List<Identity> identities = december();
        Environment env = provisioned(identities);
        List<Reconciler.Finding> findings = new Reconciler(env.roles, 90).reconcile(identities,
                List.of(env.ldap, env.erp),
                Set.of("P1005|AD:domain-admins", "P1003|AD:eng-ci-admin"), AS_OF);
        assertEquals(List.of(), findings, "provisioning its own output must reconcile cleanly");
    }

    @Test
    void anOrphanAccountIsFound() throws IOException {
        List<Identity> identities = december();
        Environment env = provisioned(identities);
        env.ldap.createAccount("x.admin", null);
        List<Reconciler.Finding> findings = new Reconciler(env.roles, 90).reconcile(identities,
                List.of(env.ldap, env.erp),
                Set.of("P1005|AD:domain-admins", "P1003|AD:eng-ci-admin"), AS_OF);
        assertEquals(1, findings.size());
        assertEquals(Reconciler.Kind.ORPHAN_ACCOUNT, findings.get(0).kind());
    }

    @Test
    void anEntitlementGrantedDirectlyInTheTargetIsFound() throws IOException {
        List<Identity> identities = december();
        Environment env = provisioned(identities);
        env.erp.grant("d.lanz", "supplier-approve");
        List<Reconciler.Finding> findings = new Reconciler(env.roles, 90).reconcile(identities,
                List.of(env.ldap, env.erp),
                Set.of("P1005|AD:domain-admins", "P1003|AD:eng-ci-admin"), AS_OF);
        assertEquals(1, findings.size());
        assertEquals(Reconciler.Kind.ROGUE_ENTITLEMENT, findings.get(0).kind());
        assertTrue(findings.get(0).detail().contains("ERP:supplier-approve"));
    }

    @Test
    void anApprovedDirectGrantIsNotAFinding() throws IOException {
        List<Identity> identities = december();
        Environment env = provisioned(identities);
        env.erp.grant("d.lanz", "supplier-approve");
        List<Reconciler.Finding> findings = new Reconciler(env.roles, 90).reconcile(identities,
                List.of(env.ldap, env.erp),
                Set.of("P1005|AD:domain-admins", "P1003|AD:eng-ci-admin",
                        "P1004|ERP:supplier-approve"), AS_OF);
        assertEquals(List.of(), findings);
    }

    @Test
    void aDormantAccountIsFound() throws IOException {
        List<Identity> identities = december();
        Environment env = provisioned(identities);
        env.ldap.recordLogin("e.vogt", LocalDate.of(2026, 5, 2));
        List<Reconciler.Finding> findings = new Reconciler(env.roles, 90).reconcile(identities,
                List.of(env.ldap, env.erp),
                Set.of("P1005|AD:domain-admins", "P1003|AD:eng-ci-admin"), AS_OF);
        assertTrue(findings.stream().anyMatch(f -> f.kind() == Reconciler.Kind.DORMANT_ACCOUNT));
    }

    @Test
    void anActiveAccountForALeaverIsCritical() throws IOException {
        Environment env = new Environment();
        Identity active = new Identity("P1008", "Hugo", "Steiner", "Engineering",
                "Contractor Developer", "CC-200", "P1901", "Remote",
                iam.model.EmploymentType.CONTRACTOR, LocalDate.of(2026, 2, 1), null);
        env.provisioning.apply(env.provisioning.plan(active, AS_OF), "svc");
        List<Identity> withLeaver = List.of(december().stream()
                .filter(i -> i.personId().equals("P1008")).findFirst().orElseThrow());
        List<Reconciler.Finding> findings = new Reconciler(env.roles, 90)
                .reconcile(withLeaver, List.of(env.ldap, env.erp), Set.of(), AS_OF);
        assertTrue(findings.stream().anyMatch(
                f -> f.kind() == Reconciler.Kind.LEAVER_ACCOUNT_ACTIVE
                        && f.severity() == iam.model.Risk.CRITICAL));
    }

    // ---------------------------------------------------------------- certification
    private Campaign campaign(Environment env, List<Identity> identities) {
        Map<String, Set<String>> held = new LinkedHashMap<>();
        identities.forEach(i -> held.put(i.personId(),
                env.provisioning.currentEntitlements(i)));
        Campaign campaign = new Campaign("CERT-1", AS_OF, AS_OF.plusDays(21));
        return campaign.addScope(identities, held, env.catalogue, AS_OF);
    }

    @Test
    void itemsAreRoutedToTheLineManager() throws IOException {
        List<Identity> identities = december();
        Campaign campaign = campaign(provisioned(identities), identities);
        assertFalse(campaign.items().isEmpty());
        assertTrue(campaign.itemsFor("P1901").stream()
                .allMatch(i -> i.personId().startsWith("P100")));
        assertTrue(campaign.itemsFor("security-team").stream()
                .allMatch(i -> i.personId().startsWith("P19")));
    }

    @Test
    void aReviewerMayNotCertifyTheirOwnAccess() throws IOException {
        List<Identity> identities = december();
        Campaign campaign = campaign(provisioned(identities), identities);
        assertThrows(IllegalArgumentException.class, () -> campaign.decide("P1901", "P1901",
                "AD:all-staff", Campaign.Decision.CERTIFIED, "mine"));
    }

    @Test
    void theWrongReviewerIsRefused() throws IOException {
        List<Identity> identities = december();
        Campaign campaign = campaign(provisioned(identities), identities);
        Campaign.Item item = campaign.itemsFor("P1901").get(0);
        assertThrows(IllegalArgumentException.class, () -> campaign.decide("P1900",
                item.personId(), item.entitlementKey(), Campaign.Decision.CERTIFIED, "ok"));
    }

    @Test
    void aRevocationNeedsAReason() throws IOException {
        List<Identity> identities = december();
        Campaign campaign = campaign(provisioned(identities), identities);
        Campaign.Item item = campaign.itemsFor("P1901").get(0);
        assertThrows(IllegalArgumentException.class, () -> campaign.decide("P1901",
                item.personId(), item.entitlementKey(), Campaign.Decision.REVOKED, ""));
    }

    @Test
    void undecidedItemsAreRevokedOnClose() throws IOException {
        List<Identity> identities = december();
        Campaign campaign = campaign(provisioned(identities), identities);
        Campaign.Item certified = campaign.itemsFor("P1901").get(0);
        campaign.decide("P1901", certified.personId(), certified.entitlementKey(),
                Campaign.Decision.CERTIFIED, "still needed");
        assertTrue(campaign.completionRate() < 1.0);

        List<Campaign.Item> revoke = campaign.close();
        assertEquals(0L, campaign.summary().get(Campaign.Decision.PENDING));
        assertEquals(campaign.items().size() - 1, revoke.size());
        assertEquals(Campaign.Decision.CERTIFIED,
                campaign.decision(certified.personId(), certified.entitlementKey()));
        assertTrue(campaign.closed());
    }

    @Test
    void aClosedCampaignRefusesFurtherDecisions() throws IOException {
        List<Identity> identities = december();
        Campaign campaign = campaign(provisioned(identities), identities);
        Campaign.Item item = campaign.itemsFor("P1901").get(0);
        campaign.close();
        assertThrows(IllegalStateException.class, () -> campaign.decide("P1901", item.personId(),
                item.entitlementKey(), Campaign.Decision.CERTIFIED, "late"));
    }

    @Test
    void aCampaignMustCloseAfterItOpens() {
        assertThrows(IllegalArgumentException.class,
                () -> new Campaign("X", AS_OF, AS_OF.minusDays(1)));
    }
}
