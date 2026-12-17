package iam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import iam.cli.Environment;
import iam.model.EmploymentType;
import iam.model.Identity;
import iam.model.Risk;
import iam.model.Role;
import iam.policy.RoleEngine;
import iam.policy.SodPolicy;
import java.time.LocalDate;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class RoleAndSodTest {

    private static final LocalDate AS_OF = LocalDate.of(2026, 12, 17);

    private static Identity person(String dept, String title, EmploymentType type) {
        return new Identity("P1", "Test", "Person", dept, title, "CC-1", "P9", "Zug", type,
                LocalDate.of(2024, 1, 1), null);
    }

    @Test
    void theShippedRoleModelIsValid() {
        assertEquals(List.of(), new Environment().roles.validate());
    }

    @Test
    void inheritanceAccumulatesEntitlements() {
        RoleEngine roles = new Environment().roles;
        Set<String> lead = roles.entitlementsOf(Set.of("engineering-lead"));
        assertTrue(lead.containsAll(roles.entitlementsOf(Set.of("engineer"))));
        assertTrue(lead.contains("AD:eng-ci-admin"));
    }

    @Test
    void aCycleIsRefusedWithThePath() {
        RoleEngine roles = new RoleEngine();
        roles.define(new Role("a", "", false).inheritsFrom("b"));
        roles.define(new Role("b", "", false).inheritsFrom("a"));
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> roles.entitlementsOf(Set.of("a")));
        assertTrue(e.getMessage().contains("cycle"));
        assertFalse(roles.validate().isEmpty());
    }

    @Test
    void duplicateRolesAndUnknownParentsAreCaught() {
        RoleEngine roles = new RoleEngine();
        roles.define(new Role("a", "", false));
        assertThrows(IllegalArgumentException.class, () -> roles.define(new Role("a", "", false)));
        roles.define(new Role("b", "", false).inheritsFrom("nope"));
        assertTrue(roles.validate().stream().anyMatch(p -> p.contains("unknown role nope")));
    }

    @Test
    void birthrightGoesToEmployeesOnly() {
        RoleEngine roles = new Environment().roles;
        assertTrue(roles.rolesFor(person("Legal", "Counsel", EmploymentType.EMPLOYEE), AS_OF)
                .contains("base-employee"));
        assertFalse(roles.rolesFor(person("Legal", "Counsel", EmploymentType.CONTRACTOR), AS_OF)
                .contains("base-employee"));
    }

    @Test
    void anInactiveIdentityGetsNoRoles() {
        RoleEngine roles = new Environment().roles;
        Identity left = new Identity("P1", "A", "B", "Engineering", "Software Engineer", "CC-1",
                "P9", "Zug", EmploymentType.EMPLOYEE, LocalDate.of(2024, 1, 1),
                LocalDate.of(2026, 1, 1));
        assertEquals(Set.of(), roles.rolesFor(left, AS_OF));
    }

    @Test
    void rulesFollowAttributesSoAMoverLosesTheOldRole() {
        RoleEngine roles = new Environment().roles;
        assertTrue(roles.rolesFor(person("Finance", "Accounts Payable Clerk",
                EmploymentType.EMPLOYEE), AS_OF).contains("finance-clerk"));
        Set<String> afterMove = roles.rolesFor(person("Procurement", "Buyer",
                EmploymentType.EMPLOYEE), AS_OF);
        assertTrue(afterMove.contains("buyer"));
        assertFalse(afterMove.contains("finance-clerk"));
    }

    @Test
    void sodDetectsTheConflictingPair() {
        SodPolicy sod = new Environment().sod;
        assertTrue(sod.check("P1", Set.of("ERP:supplier-create")).isEmpty());
        List<SodPolicy.Violation> violations =
                sod.check("P1", Set.of("ERP:supplier-create", "ERP:supplier-approve"));
        assertEquals(1, violations.size());
        assertEquals("SOD-01", violations.get(0).rule().id());
        assertFalse(violations.get(0).mitigated());
    }

    @Test
    void wouldViolateReportsOnlyNewConflicts() {
        SodPolicy sod = new Environment().sod;
        assertTrue(sod.wouldViolate("P1", Set.of("ERP:ap-invoice-entry"), "ERP:gl-reporting")
                .isEmpty());
        assertEquals(1, sod.wouldViolate("P1", Set.of("ERP:ap-invoice-entry"),
                "ERP:ap-payment-release").size());
        // Already in violation: adding the same pair again reports nothing new.
        assertTrue(sod.wouldViolate("P1",
                Set.of("ERP:ap-invoice-entry", "ERP:ap-payment-release"),
                "ERP:ap-payment-release").isEmpty());
    }

    @Test
    void aMitigationIsRecordedNotHidden() {
        SodPolicy sod = new Environment().sod;
        List<SodPolicy.Violation> violations = sod.check("P1900",
                Set.of("ERP:ap-invoice-entry", "ERP:ap-payment-release"));
        assertEquals(1, violations.size());
        assertTrue(violations.get(0).mitigated());
        assertTrue(violations.get(0).mitigation().contains("countersigned"));
    }

    @Test
    void aMitigationNeedsADescription() {
        assertThrows(IllegalArgumentException.class,
                () -> new SodPolicy().mitigate("P1", "SOD-01", "  "));
    }

    @Test
    void aRuleNeedsTwoEntitlements() {
        assertThrows(IllegalArgumentException.class, () -> new SodPolicy.Rule("X", "d",
                Set.of("ERP:one"), Risk.HIGH));
    }
}
