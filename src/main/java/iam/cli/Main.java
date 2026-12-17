package iam.cli;

import iam.connector.TargetSystem;
import iam.feed.HrFeed;
import iam.feed.Lifecycle;
import iam.governance.Campaign;
import iam.governance.Reconciler;
import iam.model.AccountState;
import iam.model.Identity;
import iam.policy.SodPolicy;
import iam.protocol.ClaimMapper;
import iam.protocol.SamlAssertion;
import iam.provisioning.Plan;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Runs the whole flow end to end: read the feed, detect lifecycle events, plan and apply
 * provisioning, reconcile the targets, run a certification campaign and write the report.
 */
public final class Main {

    private static final LocalDate AS_OF = LocalDate.of(2026, 12, 17);
    private static final Path DATA = Path.of("data");
    private static final Path BUILD = Path.of("build", "report");

    public static void main(String[] args) throws IOException {
        String command = args.length == 0 ? "all" : args[0];
        switch (command) {
            case "feed" -> feed();
            case "roles" -> roles();
            case "provision" -> provision();
            case "reconcile" -> reconcile();
            case "certify" -> certify();
            case "protocols" -> protocols();
            case "report" -> report();
            case "all" -> {
                feed();
                roles();
                provision();
                reconcile();
                certify();
                protocols();
                report();
            }
            default -> {
                System.err.println("usage: feed | roles | provision | reconcile | certify "
                        + "| protocols | report | all");
                System.exit(2);
            }
        }
    }

    private static void heading(String text) {
        System.out.println();
        System.out.println("=== " + text + " " + "=".repeat(Math.max(0, 62 - text.length())));
    }

    private static void feed() throws IOException {
        heading("HR FEED AND LIFECYCLE");
        HrFeed.Result previous = HrFeed.read(DATA.resolve("hr_2026_11.csv"));
        HrFeed.Result current = HrFeed.read(DATA.resolve("hr_2026_12.csv"));
        System.out.printf("November feed: %d identities, %d rejected%n",
                previous.identities().size(), previous.rejects().size());
        System.out.printf("December feed: %d identities, %d rejected%n",
                current.identities().size(), current.rejects().size());
        for (Lifecycle.Event event : Lifecycle.diff(previous.identities(), current.identities(),
                AS_OF)) {
            System.out.println("  " + event);
        }
        HrFeed.Result broken = HrFeed.read(DATA.resolve("hr_broken.csv"));
        System.out.printf("%nBroken feed: %d accepted, %d rejected with a reason%n",
                broken.identities().size(), broken.rejects().size());
        broken.rejects().forEach(r -> System.out.println("  " + r));
    }

    private static void roles() {
        heading("ROLE MODEL");
        Environment env = new Environment();
        List<String> problems = env.roles.validate();
        System.out.printf("%d roles, %d entitlements in the catalogue, %d SoD rules, "
                        + "%d model problems%n",
                env.roles.roleNames().size(), env.catalogue.size(), env.sod.rules().size(),
                problems.size());
        problems.forEach(p -> System.out.println("  problem: " + p));
        for (String name : env.roles.roleNames()) {
            System.out.printf("  %-18s -> %s%n", name,
                    String.join(", ", env.roles.entitlementsOf(Set.of(name))));
        }
    }

    private static Environment provisionedEnvironment(List<Identity> identities) {
        Environment env = new Environment();
        // Approvals that a manager granted through the request process.
        env.provisioning.approve("P1005", "AD:domain-admins", "P1901");
        env.provisioning.approve("P1003", "AD:eng-ci-admin", "P1901");
        env.provisioning.approve("P1002", "ERP:ap-payment-release", "P1900");
        env.provisioning.approve("P1001", "ERP:supplier-create", "P1900");

        for (Identity identity : identities) {
            Plan plan = env.provisioning.plan(identity, AS_OF);
            env.provisioning.apply(plan, "provisioning-service");
        }
        // Access granted directly in the target system, outside the process. Reconciliation
        // has to find this; nothing else will.
        env.ldap.createAccount("x.admin", null);
        env.ldap.grant("x.admin", "domain-admins");
        env.erp.grant("d.lanz", "supplier-approve");
        // Granted straight in the ERP by an administrator: this is how a segregation of duties
        // pair is completed without the provisioning engine ever seeing it.
        env.erp.grant("a.businger", "supplier-approve");
        env.ldap.recordLogin("e.vogt", LocalDate.of(2026, 5, 2));
        return env;
    }

    private static void provision() throws IOException {
        heading("PROVISIONING");
        List<Identity> identities = HrFeed.read(DATA.resolve("hr_2026_12.csv")).identities();
        Environment env = new Environment();
        env.provisioning.approve("P1005", "AD:domain-admins", "P1901");
        env.provisioning.approve("P1003", "AD:eng-ci-admin", "P1901");
        env.provisioning.approve("P1002", "ERP:ap-payment-release", "P1900");
        env.provisioning.approve("P1001", "ERP:supplier-create", "P1900");
        for (Identity identity : identities) {
            Plan plan = env.provisioning.plan(identity, AS_OF);
            if (!plan.empty()) {
                System.out.println("  " + plan);
            }
            env.provisioning.apply(plan, "provisioning-service");
        }
        System.out.printf("%n%d audit entries written%n", env.audit.size());
    }

    private static void reconcile() throws IOException {
        heading("RECONCILIATION");
        List<Identity> identities = HrFeed.read(DATA.resolve("hr_2026_12.csv")).identities();
        Environment env = provisionedEnvironment(identities);
        Reconciler reconciler = new Reconciler(env.roles, 90);
        List<Reconciler.Finding> findings = reconciler.reconcile(identities,
                List.of(env.ldap, env.erp),
                Set.of("P1005|AD:domain-admins", "P1003|AD:eng-ci-admin"), AS_OF);
        findings.forEach(f -> System.out.println("  " + f));
        System.out.printf("%n%d findings%n", findings.size());

        heading("SEGREGATION OF DUTIES");
        for (Identity identity : identities) {
            Set<String> held = heldBy(env, identity);
            List<SodPolicy.Violation> violations = env.sod.check(identity.personId(), held);
            violations.forEach(v -> System.out.println("  " + v));
        }
    }

    private static void certify() throws IOException {
        heading("ACCESS CERTIFICATION");
        List<Identity> identities = HrFeed.read(DATA.resolve("hr_2026_12.csv")).identities();
        Environment env = provisionedEnvironment(identities);
        Map<String, Set<String>> held = heldByEveryone(env, identities);
        Campaign campaign = new Campaign("CERT-2026-Q4", AS_OF, AS_OF.plusDays(21));
        campaign.addScope(identities, held, env.catalogue, AS_OF);
        System.out.printf("%d items across %d reviewers%n", campaign.items().size(),
                campaign.items().stream().map(Campaign.Item::reviewerId).distinct().count());

        // One reviewer does their work, another does not.
        for (Campaign.Item item : campaign.itemsFor("P1901")) {
            boolean keep = !item.entitlementKey().equals("ERP:supplier-approve");
            campaign.decide("P1901", item.personId(), item.entitlementKey(),
                    keep ? Campaign.Decision.CERTIFIED : Campaign.Decision.REVOKED,
                    keep ? "still required for the role" : "granted outside the process");
        }
        System.out.printf("completion before close: %.0f%%%n", campaign.completionRate() * 100);
        List<Campaign.Item> revoke = campaign.close();
        System.out.printf("closed: %s%n", campaign.summary());
        System.out.printf("%d entitlements to revoke, of which %d were never reviewed%n",
                revoke.size(),
                revoke.stream().filter(i -> "not reviewed before the campaign closed"
                        .equals(campaign.comment(i.personId(), i.entitlementKey()))).count());
    }

    private static void protocols() {
        heading("PROTOCOLS");
        String xml = """
                <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                ID="_a1" IssueInstant="2026-12-17T08:00:00Z" Version="2.0">
                  <saml:Issuer>https://idp.example.internal</saml:Issuer>
                  <saml:Subject><saml:NameID>c.pfister</saml:NameID></saml:Subject>
                  <saml:Conditions NotBefore="2026-12-17T07:55:00Z"
                                   NotOnOrAfter="2026-12-17T08:30:00Z">
                    <saml:AudienceRestriction>
                      <saml:Audience>urn:app:timesheets</saml:Audience>
                    </saml:AudienceRestriction>
                  </saml:Conditions>
                  <saml:AttributeStatement>
                    <saml:Attribute Name="department">
                      <saml:AttributeValue>Engineering</saml:AttributeValue>
                    </saml:Attribute>
                    <saml:Attribute Name="groups">
                      <saml:AttributeValue>eng-repos</saml:AttributeValue>
                      <saml:AttributeValue>all-staff</saml:AttributeValue>
                    </saml:Attribute>
                  </saml:AttributeStatement>
                </saml:Assertion>
                """;
        SamlAssertion assertion = SamlAssertion.parse(xml);
        Instant now = Instant.parse("2026-12-17T08:05:00Z");
        System.out.println("  SAML subject      " + assertion.subject());
        System.out.println("  SAML groups       " + assertion.attribute("groups"));
        System.out.println("  valid for app     "
                + assertion.validate("https://idp.example.internal", "urn:app:timesheets", now, 60));
        System.out.println("  wrong audience    "
                + assertion.validate("https://idp.example.internal", "urn:app:payroll", now, 60));
        System.out.println("  replayed an hour later "
                + assertion.validate("https://idp.example.internal", "urn:app:timesheets",
                        now.plusSeconds(3600), 60));

        Environment env = new Environment();
        ClaimMapper mapper = new ClaimMapper().register(new ClaimMapper.Client(
                "timesheets", "urn:app:timesheets", Set.of("openid", "profile", "groups"),
                Set.of("eng-")));
        Identity carla = new Identity("P1003", "Carla", "Pfister", "Engineering", "Team Lead",
                "CC-200", "P1901", "Zurich", iam.model.EmploymentType.EMPLOYEE,
                LocalDate.of(2023, 1, 15), null);
        Set<String> groups = new LinkedHashSet<>(List.of("all-staff", "eng-repos", "eng-ci-admin",
                "finance-reporting"));
        System.out.println("  OIDC claims       "
                + ClaimMapper.toJson(mapper.idTokenClaims("timesheets", carla, groups,
                        now.getEpochSecond(), 3600)));
        System.out.println("  rejected scopes   "
                + mapper.rejectUnregisteredScopes("timesheets", Set.of("openid", "payroll.read")));

        System.out.println("  LDAP filter       (&(objectClass=groupOfNames)(cn=file-share-*)) -> "
                + env.ldap.search("(&(objectClass=groupOfNames)(cn=file-share-*))").size()
                + " groups");
        env.erp.createAccount("c.pfister", "P1003");
        env.erp.grant("c.pfister", "purchase-requisition");
        System.out.println("  SCIM user");
        env.erp.toScimJson("c.pfister").lines()
                .forEach(l -> System.out.println("    " + l));
    }

    private static void report() throws IOException {
        heading("REPORT");
        List<Identity> identities = HrFeed.read(DATA.resolve("hr_2026_12.csv")).identities();
        Environment env = new Environment();
        env.provisioning.approve("P1005", "AD:domain-admins", "P1901");
        env.provisioning.approve("P1003", "AD:eng-ci-admin", "P1901");
        env.provisioning.approve("P1002", "ERP:ap-payment-release", "P1900");
        env.provisioning.approve("P1001", "ERP:supplier-create", "P1900");
        List<Plan> plans = new ArrayList<>();
        for (Identity identity : identities) {
            Plan plan = env.provisioning.plan(identity, AS_OF);
            plans.add(plan);
            env.provisioning.apply(plan, "provisioning-service");
        }
        env.ldap.createAccount("x.admin", null);
        env.ldap.grant("x.admin", "domain-admins");
        env.erp.grant("d.lanz", "supplier-approve");
        env.erp.grant("a.businger", "supplier-approve");
        env.ldap.recordLogin("e.vogt", LocalDate.of(2026, 5, 2));

        List<Reconciler.Finding> findings = new Reconciler(env.roles, 90).reconcile(identities,
                List.of(env.ldap, env.erp),
                Set.of("P1005|AD:domain-admins", "P1003|AD:eng-ci-admin"), AS_OF);
        Map<String, Set<String>> held = heldByEveryone(env, identities);
        List<SodPolicy.Violation> violations = new ArrayList<>();
        identities.forEach(i -> violations.addAll(
                env.sod.check(i.personId(), held.getOrDefault(i.personId(), Set.of()))));

        Campaign campaign = new Campaign("CERT-2026-Q4", AS_OF, AS_OF.plusDays(21));
        campaign.addScope(identities, held, env.catalogue, AS_OF);
        for (Campaign.Item item : campaign.itemsFor("P1901")) {
            boolean keep = !item.entitlementKey().equals("ERP:supplier-approve");
            campaign.decide("P1901", item.personId(), item.entitlementKey(),
                    keep ? Campaign.Decision.CERTIFIED : Campaign.Decision.REVOKED,
                    keep ? "still required for the role" : "granted outside the process");
        }

        Files.createDirectories(BUILD);
        Path html = BUILD.resolve("access_report.html");
        Files.writeString(html, Report.render(AS_OF, identities, plans, findings, violations,
                campaign, held, env.audit), StandardCharsets.UTF_8);
        Path csv = BUILD.resolve("audit_log.csv");
        Files.writeString(csv, env.audit.toCsv(), StandardCharsets.UTF_8);
        System.out.println("  wrote " + html);
        System.out.println("  wrote " + csv);
        System.out.printf("  %d plans, %d findings, %d SoD violations, %d audit entries%n",
                plans.size(), findings.size(), violations.size(), env.audit.size());
    }

    private static Set<String> heldBy(Environment env, Identity identity) {
        Set<String> held = new LinkedHashSet<>();
        for (TargetSystem system : List.of(env.ldap, env.erp)) {
            system.readAccounts().stream()
                    .filter(a -> identity.personId().equals(a.ownerPersonId())
                            && a.state() == AccountState.ACTIVE)
                    .forEach(a -> a.entitlements()
                            .forEach(e -> held.add(system.name() + ":" + e)));
        }
        return held;
    }

    private static Map<String, Set<String>> heldByEveryone(Environment env,
                                                           List<Identity> identities) {
        Map<String, Set<String>> held = new LinkedHashMap<>();
        identities.forEach(i -> held.put(i.personId(), heldBy(env, i)));
        return held;
    }
}
