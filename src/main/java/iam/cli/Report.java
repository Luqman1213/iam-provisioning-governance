package iam.cli;

import iam.audit.AuditLog;
import iam.governance.Campaign;
import iam.governance.Reconciler;
import iam.model.Identity;
import iam.policy.SodPolicy;
import iam.provisioning.Plan;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** A single self-contained HTML access report: the auditing and reporting side of the work. */
public final class Report {

    private static final String CSS = """
            body{font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;color:#15202b}
            .wrap{max-width:1040px;margin:0 auto;padding:30px 24px 60px}
            h1{font-size:21px;margin:0 0 3px}
            h2{font-size:15px;margin:30px 0 8px;border-bottom:1px solid #d9dfe5;padding-bottom:5px;
               text-transform:uppercase;letter-spacing:.06em}
            .sub{color:#5c6b7a;margin-bottom:10px}
            table{border-collapse:collapse;width:100%;margin:8px 0;font-size:12.5px}
            th,td{border-bottom:1px solid #e7ebef;padding:5px 8px;text-align:left;vertical-align:top}
            th{background:#f5f7f9;font-weight:600;font-size:10.5px;text-transform:uppercase;
               letter-spacing:.05em}
            .kpi{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0}
            .kpi div{border:1px solid #d9dfe5;border-radius:6px;padding:9px 13px;min-width:118px}
            .kpi b{display:block;font-size:19px}
            .kpi span{color:#5c6b7a;font-size:10.5px;text-transform:uppercase;letter-spacing:.05em}
            .CRITICAL{color:#8b1a1a;font-weight:600}.HIGH{color:#8a5200;font-weight:600}
            .MEDIUM{color:#2b5c8a}.LOW{color:#45535f}
            code{font-size:11.5px;background:#f5f7f9;padding:1px 4px;border-radius:3px}
            .foot{margin-top:36px;color:#7b8794;font-size:11px;border-top:1px solid #e7ebef;
                  padding-top:9px}
            """;

    private Report() {
    }

    public static String render(LocalDate asOf, List<Identity> identities, List<Plan> plans,
                                List<Reconciler.Finding> findings,
                                List<SodPolicy.Violation> violations, Campaign campaign,
                                Map<String, Set<String>> held, AuditLog audit) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
                .append("<title>Access report ").append(asOf).append("</title><style>")
                .append(CSS).append("</style></head><body><div class='wrap'>");
        sb.append("<h1>Identity and access report</h1>");
        sb.append("<div class='sub'>As at ").append(asOf).append(" &middot; ")
                .append(identities.size()).append(" identities &middot; two connected systems")
                .append("</div>");

        long blocked = plans.stream().mapToLong(p -> p.blocked().size()).sum();
        long critical = findings.stream()
                .filter(f -> f.severity() == iam.model.Risk.CRITICAL).count();
        sb.append("<div class='kpi'>")
                .append(kpi(String.valueOf(plans.stream().filter(p -> !p.empty()).count()),
                        "identities with changes"))
                .append(kpi(String.valueOf(blocked), "blocked actions"))
                .append(kpi(String.valueOf(findings.size()), "reconciliation findings"))
                .append(kpi(String.valueOf(critical), "critical findings"))
                .append(kpi(String.valueOf(violations.size()), "SoD violations"))
                .append(kpi(String.valueOf(audit.size()), "audit entries"))
                .append("</div>");

        sb.append("<h2>Provisioning plan</h2>");
        sb.append("<table><thead><tr><th>Person</th><th>Action</th><th>Target</th>"
                + "<th>Reason</th></tr></thead><tbody>");
        for (Plan plan : plans) {
            for (var action : plan.actions()) {
                sb.append("<tr><td>").append(esc(plan.identity().personId())).append(" ")
                        .append(esc(plan.identity().displayName())).append("</td><td>")
                        .append(action.blocked() ? "<span class='CRITICAL'>BLOCKED "
                                + action.type() + "</span>" : action.type())
                        .append("</td><td><code>")
                        .append(esc(action.entitlementKey() == null
                                ? action.system() + ":" + action.accountId()
                                : action.entitlementKey()))
                        .append("</code></td><td>").append(esc(action.reason()))
                        .append("</td></tr>");
            }
        }
        sb.append("</tbody></table>");

        sb.append("<h2>Segregation of duties</h2>");
        if (violations.isEmpty()) {
            sb.append("<p>No violations.</p>");
        } else {
            sb.append("<table><thead><tr><th>Rule</th><th>Severity</th><th>Person</th>"
                    + "<th>Conflict</th><th>Mitigation</th></tr></thead><tbody>");
            for (SodPolicy.Violation v : violations) {
                sb.append("<tr><td>").append(esc(v.rule().id())).append("</td><td class='")
                        .append(v.rule().severity()).append("'>").append(v.rule().severity())
                        .append("</td><td>").append(esc(v.personId())).append("</td><td><code>")
                        .append(esc(String.join(" + ", v.rule().conflictingEntitlements())))
                        .append("</code></td><td>")
                        .append(v.mitigated() ? esc(v.mitigation())
                                : "<span class='CRITICAL'>none</span>")
                        .append("</td></tr>");
            }
            sb.append("</tbody></table>");
        }

        sb.append("<h2>Reconciliation findings</h2>");
        sb.append("<table><thead><tr><th>Severity</th><th>Finding</th><th>System</th>"
                + "<th>Account</th><th>Detail</th></tr></thead><tbody>");
        for (Reconciler.Finding f : findings) {
            sb.append("<tr><td class='").append(f.severity()).append("'>").append(f.severity())
                    .append("</td><td>").append(f.kind()).append("</td><td>")
                    .append(esc(f.system())).append("</td><td><code>")
                    .append(esc(f.accountId())).append("</code></td><td>")
                    .append(esc(f.detail())).append("</td></tr>");
        }
        sb.append("</tbody></table>");

        if (campaign != null) {
            sb.append("<h2>Access certification ").append(esc(campaign.id())).append("</h2>");
            sb.append("<div class='sub'>Closes ").append(campaign.closes())
                    .append(" &middot; completion ")
                    .append(Math.round(campaign.completionRate() * 100)).append("%")
                    .append(" &middot; undecided items are revoked on close</div>");
            sb.append("<table><thead><tr><th>Person</th><th>Entitlement</th><th>Reviewer</th>"
                    + "<th>Risk</th><th>Decision</th><th>Comment</th></tr></thead><tbody>");
            for (Campaign.Item item : campaign.items()) {
                sb.append("<tr><td>").append(esc(item.personId())).append("</td><td><code>")
                        .append(esc(item.entitlementKey())).append("</code></td><td>")
                        .append(esc(item.reviewerId())).append("</td><td class='")
                        .append(item.risk()).append("'>").append(item.risk()).append("</td><td>")
                        .append(campaign.decision(item.personId(), item.entitlementKey()))
                        .append("</td><td>")
                        .append(esc(campaign.comment(item.personId(), item.entitlementKey())))
                        .append("</td></tr>");
            }
            sb.append("</tbody></table>");
        }

        sb.append("<h2>Who has what</h2>");
        sb.append("<table><thead><tr><th>Person</th><th>Entitlements</th></tr></thead><tbody>");
        for (Identity identity : identities) {
            Set<String> entitlements = held.getOrDefault(identity.personId(), Set.of());
            sb.append("<tr><td>").append(esc(identity.personId())).append(" ")
                    .append(esc(identity.displayName())).append("<br><span class='sub'>")
                    .append(esc(identity.department())).append(" &middot; ")
                    .append(esc(identity.jobTitle())).append("</span></td><td><code>")
                    .append(entitlements.isEmpty() ? "none"
                            : esc(String.join("</code> <code>", entitlements)))
                    .append("</code></td></tr>");
        }
        sb.append("</tbody></table>");

        sb.append("<h2>Audit trail</h2>");
        sb.append("<table><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Person</th>"
                + "<th>Target</th><th>Reason</th></tr></thead><tbody>");
        for (AuditLog.Entry e : audit.entries()) {
            sb.append("<tr><td>").append(e.at()).append("</td><td>").append(esc(e.actor()))
                    .append("</td><td>").append(esc(e.action())).append("</td><td>")
                    .append(esc(e.subjectPersonId())).append("</td><td><code>")
                    .append(esc(e.target())).append("</code></td><td>").append(esc(e.reason()))
                    .append("</td></tr>");
        }
        sb.append("</tbody></table>");

        sb.append("<div class='foot'>Generated by the IAM demonstration toolkit. Invented "
                + "identities and systems; not a production access report.</div>");
        return sb.append("</div></body></html>").toString();
    }

    private static String kpi(String value, String label) {
        return "<div><b>" + value + "</b><span>" + label + "</span></div>";
    }

    private static String esc(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
