package iam.cli;

import iam.audit.AuditLog;
import iam.connector.LdapDirectory;
import iam.connector.ScimSystem;
import iam.model.Entitlement;
import iam.model.EmploymentType;
import iam.model.Risk;
import iam.model.Role;
import iam.policy.RoleEngine;
import iam.policy.SodPolicy;
import iam.provisioning.ProvisioningEngine;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Wires a demonstration environment: two target systems, an entitlement catalogue, a role model
 * with inheritance, assignment rules and a segregation-of-duties policy.
 */
public final class Environment {

    public final LdapDirectory ldap = new LdapDirectory(
            "AD", "ou=people,dc=example,dc=internal", "ou=groups,dc=example,dc=internal");
    public final ScimSystem erp = new ScimSystem("ERP");
    public final RoleEngine roles = new RoleEngine();
    public final SodPolicy sod = new SodPolicy();
    public final AuditLog audit;
    public final ProvisioningEngine provisioning;
    public final Map<String, Entitlement> catalogue = new LinkedHashMap<>();

    public Environment() {
        this(new AuditLog());
    }

    public Environment(AuditLog audit) {
        this.audit = audit;
        this.provisioning = new ProvisioningEngine(roles, sod, audit);

        for (String group : new String[] {
                "all-staff", "vpn-users", "eng-repos", "eng-ci-admin", "finance-reporting",
                "domain-admins", "file-share-finance", "file-share-engineering"}) {
            ldap.addGroup(group, group.replace('-', ' '));
        }
        for (String group : new String[] {
                "ap-invoice-entry", "ap-payment-release", "supplier-create", "supplier-approve",
                "gl-reporting", "purchase-requisition"}) {
            erp.addGroup(group);
        }

        catalogue(new Entitlement("AD", "all-staff", "Baseline directory access", Risk.LOW));
        catalogue(new Entitlement("AD", "vpn-users", "Remote access", Risk.MEDIUM));
        catalogue(new Entitlement("AD", "eng-repos", "Source control", Risk.MEDIUM));
        catalogue(new Entitlement("AD", "eng-ci-admin", "CI administration", Risk.HIGH));
        catalogue(new Entitlement("AD", "finance-reporting", "Finance reporting share", Risk.MEDIUM));
        catalogue(new Entitlement("AD", "domain-admins", "Full directory control", Risk.CRITICAL));
        catalogue(new Entitlement("AD", "file-share-finance", "Finance file share", Risk.MEDIUM));
        catalogue(new Entitlement("AD", "file-share-engineering", "Engineering share", Risk.LOW));
        catalogue(new Entitlement("ERP", "ap-invoice-entry", "Enter supplier invoices", Risk.MEDIUM));
        catalogue(new Entitlement("ERP", "ap-payment-release", "Release payments", Risk.CRITICAL));
        catalogue(new Entitlement("ERP", "supplier-create", "Create suppliers", Risk.HIGH));
        catalogue(new Entitlement("ERP", "supplier-approve", "Approve suppliers", Risk.HIGH));
        catalogue(new Entitlement("ERP", "gl-reporting", "General ledger reporting", Risk.MEDIUM));
        catalogue(new Entitlement("ERP", "purchase-requisition", "Raise requisitions", Risk.LOW));

        roles.define(new Role("base-employee", "Everyone internal", true)
                .grants("AD:all-staff", "ERP:purchase-requisition"));
        roles.define(new Role("remote-worker", "Remote access", false).grants("AD:vpn-users"));
        roles.define(new Role("engineer", "Software engineering", false)
                .inheritsFrom("base-employee")
                .grants("AD:eng-repos", "AD:file-share-engineering"));
        roles.define(new Role("engineering-lead", "Engineering team lead", false)
                .inheritsFrom("engineer")
                .grants("AD:eng-ci-admin"));
        roles.define(new Role("finance-clerk", "Accounts payable", false)
                .inheritsFrom("base-employee")
                .grants("ERP:ap-invoice-entry", "AD:file-share-finance"));
        roles.define(new Role("finance-manager", "Finance management", false)
                .inheritsFrom("finance-clerk")
                .grants("ERP:ap-payment-release", "ERP:gl-reporting", "AD:finance-reporting"));
        roles.define(new Role("buyer", "Procurement", false)
                .inheritsFrom("base-employee")
                .grants("ERP:supplier-create"));
        roles.define(new Role("sysadmin", "Directory administration", false)
                .inheritsFrom("base-employee")
                .grants("AD:domain-admins", "AD:vpn-users"));

        roles.rule("engineers", i -> i.department().equals("Engineering")
                && i.employmentType() != EmploymentType.INTERN
                && !i.jobTitle().equals("Team Lead"), "engineer");
        roles.rule("engineering leads", i -> i.department().equals("Engineering")
                && i.jobTitle().equals("Team Lead"), "engineering-lead");
        roles.rule("finance clerks", i -> i.department().equals("Finance")
                && i.jobTitle().contains("Clerk"), "finance-clerk");
        roles.rule("finance managers", i -> i.department().equals("Finance")
                && i.jobTitle().contains("Manager"), "finance-manager");
        roles.rule("buyers", i -> i.department().equals("Procurement"), "buyer");
        roles.rule("system administrators",
                i -> i.jobTitle().equals("System Administrator"), "sysadmin");
        roles.rule("remote staff", i -> i.location().equals("Remote"), "remote-worker");

        sod.add(new SodPolicy.Rule("SOD-01",
                "Creating a supplier and approving it allows an invented supplier to be paid",
                java.util.Set.of("ERP:supplier-create", "ERP:supplier-approve"), Risk.CRITICAL));
        sod.add(new SodPolicy.Rule("SOD-02",
                "Entering an invoice and releasing the payment allows self-payment",
                java.util.Set.of("ERP:ap-invoice-entry", "ERP:ap-payment-release"), Risk.CRITICAL));
        sod.add(new SodPolicy.Rule("SOD-03",
                "Directory administration combined with payment release defeats every control",
                java.util.Set.of("AD:domain-admins", "ERP:ap-payment-release"), Risk.HIGH));

        // A compensating control recorded against one person and one rule. The violation is
        // still reported; it is accepted with an owner and a reason rather than hidden.
        sod.mitigate("P1900", "SOD-02",
                "CFO: every payment above 10k countersigned by the board, reviewed quarterly");

        provisioning.register(ldap).register(erp);
        catalogue.values().forEach(provisioning::catalogue);
    }

    private void catalogue(Entitlement entitlement) {
        catalogue.put(entitlement.key(), entitlement);
    }
}
