package iam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import iam.cli.Environment;
import iam.feed.HrFeed;
import iam.model.AccountState;
import iam.model.EmploymentType;
import iam.model.Identity;
import iam.provisioning.Action;
import iam.provisioning.Plan;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ProvisioningTest {

    private static final LocalDate AS_OF = LocalDate.of(2026, 12, 17);
    private static final Path DATA = Path.of("data");

    private static List<Identity> december() throws IOException {
        return HrFeed.read(DATA.resolve("hr_2026_12.csv")).identities();
    }

    private static Identity person(List<Identity> all, String id) {
        return all.stream().filter(i -> i.personId().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void aJoinerGetsAnAccountAndBirthrightAccess() throws IOException {
        Environment env = new Environment();
        Identity katja = person(december(), "P1009");
        Plan plan = env.provisioning.plan(katja, AS_OF);
        assertEquals(2, plan.count(Action.Type.CREATE_ACCOUNT));
        env.provisioning.apply(plan, "test");
        Set<String> held = env.provisioning.currentEntitlements(katja);
        assertTrue(held.contains("AD:all-staff"));
        assertTrue(held.contains("ERP:ap-invoice-entry"));
    }

    @Test
    void aMoverLosesTheOldAccessAndGainsTheNew() throws IOException {
        Environment env = new Environment();
        Identity clerk = new Identity("P1001", "Anna", "Businger", "Finance",
                "Accounts Payable Clerk", "CC-400", "P1900", "Zug", EmploymentType.EMPLOYEE,
                LocalDate.of(2021, 3, 1), null);
        env.provisioning.apply(env.provisioning.plan(clerk, AS_OF), "test");
        assertTrue(env.provisioning.currentEntitlements(clerk).contains("ERP:ap-invoice-entry"));

        Identity buyer = person(december(), "P1001");
        Plan plan = env.provisioning.plan(buyer, AS_OF);
        assertTrue(plan.actions().stream().anyMatch(a -> a.type() == Action.Type.REVOKE
                && "ERP:ap-invoice-entry".equals(a.entitlementKey())));
        env.provisioning.apply(plan, "test");
        Set<String> after = env.provisioning.currentEntitlements(buyer);
        assertFalse(after.contains("ERP:ap-invoice-entry"), "old access survived the transfer");
        assertFalse(after.contains("AD:file-share-finance"));
    }

    @Test
    void aLeaverIsDisabledEverywhereAndKeepsNoEntitlements() throws IOException {
        Environment env = new Environment();
        Identity active = new Identity("P1008", "Hugo", "Steiner", "Engineering",
                "Contractor Developer", "CC-200", "P1901", "Remote", EmploymentType.CONTRACTOR,
                LocalDate.of(2026, 2, 1), null);
        env.provisioning.apply(env.provisioning.plan(active, AS_OF), "test");
        assertFalse(env.provisioning.currentEntitlements(active).isEmpty());

        Identity left = person(december(), "P1008");
        Plan plan = env.provisioning.plan(left, AS_OF);
        assertEquals(2, plan.count(Action.Type.DISABLE_ACCOUNT));
        env.provisioning.apply(plan, "test");
        assertTrue(env.ldap.readAccounts().stream()
                .filter(a -> "P1008".equals(a.ownerPersonId()))
                .allMatch(a -> a.state() == AccountState.DISABLED));
        assertTrue(env.provisioning.currentEntitlements(left).isEmpty());
    }

    @Test
    void aHighRiskEntitlementWithoutApprovalIsBlockedNotSkipped() throws IOException {
        Environment env = new Environment();
        Identity buyer = person(december(), "P1006");
        Plan plan = env.provisioning.plan(buyer, AS_OF);
        List<Action> blocked = plan.blocked();
        assertEquals(1, blocked.size());
        assertEquals("ERP:supplier-create", blocked.get(0).entitlementKey());
        assertTrue(blocked.get(0).reason().contains("without an approval"));

        env.provisioning.approve("P1006", "ERP:supplier-create", "P1900");
        assertTrue(env.provisioning.plan(buyer, AS_OF).blocked().isEmpty());
    }

    @Test
    void segregationOfDutiesBlocksTheSecondHalfOfAPairInOneRun() throws IOException {
        Environment env = new Environment();
        env.provisioning.approve("P1002", "ERP:ap-payment-release", "P1900");
        Plan plan = env.provisioning.plan(person(december(), "P1002"), AS_OF);
        List<Action> blocked = plan.blocked();
        assertEquals(1, blocked.size());
        assertEquals("ERP:ap-payment-release", blocked.get(0).entitlementKey());
        assertTrue(blocked.get(0).reason().contains("SOD-02"));
    }

    @Test
    void aBlockedActionIsNeverApplied() throws IOException {
        Environment env = new Environment();
        Identity buyer = person(december(), "P1006");
        Plan plan = env.provisioning.plan(buyer, AS_OF);
        env.provisioning.apply(plan, "test");
        assertFalse(env.provisioning.currentEntitlements(buyer).contains("ERP:supplier-create"));
        assertEquals(1, env.audit.ofAction("BLOCKED").size());
    }

    @Test
    void planningTwiceChangesNothingTheSecondTime() throws IOException {
        Environment env = new Environment();
        Identity dario = person(december(), "P1004");
        env.provisioning.apply(env.provisioning.plan(dario, AS_OF), "test");
        assertTrue(env.provisioning.plan(dario, AS_OF).empty(),
                "a second run must be a no-op, otherwise the engine fights the target system");
    }

    @Test
    void theAuditTrailRecordsEveryChange() throws IOException {
        Environment env = new Environment();
        env.provisioning.apply(env.provisioning.plan(person(december(), "P1009"), AS_OF), "svc");
        assertTrue(env.audit.size() >= 6);
        assertTrue(env.audit.forPerson("P1009").stream()
                .allMatch(e -> e.actor().equals("svc")));
        assertTrue(env.audit.toCsv().startsWith("timestamp,actor,action,person_id,target,reason"));
    }
}
