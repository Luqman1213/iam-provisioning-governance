package iam.governance;

import iam.model.Entitlement;
import iam.model.Identity;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * An access certification campaign: managers confirm or revoke what their people hold.
 *
 * <p>Two rules make a campaign worth running. A reviewer may not certify their own access, and
 * anything left undecided when the campaign closes is revoked rather than kept. Campaigns that
 * default to keep are the reason entitlements accumulate for a decade.
 */
public final class Campaign {

    public enum Decision { PENDING, CERTIFIED, REVOKED }

    public record Item(String personId, String entitlementKey, String reviewerId,
                       iam.model.Risk risk) {
    }

    private final String id;
    private final LocalDate opened;
    private final LocalDate closes;
    private final List<Item> items = new ArrayList<>();
    private final Map<String, Decision> decisions = new LinkedHashMap<>();
    private final Map<String, String> comments = new LinkedHashMap<>();
    private boolean closed;

    public Campaign(String id, LocalDate opened, LocalDate closes) {
        if (!closes.isAfter(opened)) {
            throw new IllegalArgumentException("a campaign must close after it opens");
        }
        this.id = id;
        this.opened = opened;
        this.closes = closes;
    }

    public String id() {
        return id;
    }

    public LocalDate closes() {
        return closes;
    }

    /** Builds the review items: every entitlement due for review, routed to the line manager. */
    public Campaign addScope(List<Identity> identities, Map<String, Set<String>> held,
                             Map<String, Entitlement> catalogue, LocalDate asOf) {
        for (Identity identity : identities) {
            if (!identity.activeOn(asOf)) {
                continue;
            }
            String reviewer = identity.managerId() == null ? "security-team"
                    : identity.managerId();
            for (String key : held.getOrDefault(identity.personId(), Set.of())) {
                Entitlement entitlement = catalogue.get(key);
                iam.model.Risk risk = entitlement == null ? iam.model.Risk.MEDIUM
                        : entitlement.riskLevel();
                Item item = new Item(identity.personId(), key, reviewer, risk);
                items.add(item);
                decisions.put(key(item), Decision.PENDING);
            }
        }
        return this;
    }

    public List<Item> items() {
        return List.copyOf(items);
    }

    public List<Item> itemsFor(String reviewerId) {
        return items.stream().filter(i -> i.reviewerId().equals(reviewerId)).toList();
    }

    public void decide(String reviewerId, String personId, String entitlementKey,
                       Decision decision, String comment) {
        if (closed) {
            throw new IllegalStateException("campaign " + id + " is closed");
        }
        if (reviewerId.equals(personId)) {
            throw new IllegalArgumentException(
                    "a reviewer may not certify their own access: " + reviewerId);
        }
        Item item = items.stream()
                .filter(i -> i.personId().equals(personId)
                        && i.entitlementKey().equals(entitlementKey))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException(
                        "not in scope: " + personId + " / " + entitlementKey));
        if (!item.reviewerId().equals(reviewerId)) {
            throw new IllegalArgumentException(
                    reviewerId + " is not the reviewer for " + personId + " / " + entitlementKey);
        }
        if (decision == Decision.REVOKED && (comment == null || comment.isBlank())) {
            throw new IllegalArgumentException("a revocation needs a reason");
        }
        decisions.put(key(item), decision);
        comments.put(key(item), comment);
    }

    public Decision decision(String personId, String entitlementKey) {
        return decisions.getOrDefault(personId + "|" + entitlementKey, Decision.PENDING);
    }

    /** Closes the campaign. Undecided items are revoked, and the result lists everything to remove. */
    public List<Item> close() {
        closed = true;
        List<Item> toRevoke = new ArrayList<>();
        for (Item item : items) {
            Decision decision = decisions.get(key(item));
            if (decision == Decision.PENDING) {
                decisions.put(key(item), Decision.REVOKED);
                comments.put(key(item), "not reviewed before the campaign closed");
                toRevoke.add(item);
            } else if (decision == Decision.REVOKED) {
                toRevoke.add(item);
            }
        }
        return toRevoke;
    }

    public boolean closed() {
        return closed;
    }

    public String comment(String personId, String entitlementKey) {
        return comments.get(personId + "|" + entitlementKey);
    }

    public Map<Decision, Long> summary() {
        Map<Decision, Long> out = new LinkedHashMap<>();
        for (Decision d : Decision.values()) {
            out.put(d, decisions.values().stream().filter(v -> v == d).count());
        }
        return out;
    }

    public double completionRate() {
        if (items.isEmpty()) {
            return 1.0;
        }
        long done = decisions.values().stream().filter(d -> d != Decision.PENDING).count();
        return Math.round(1000.0 * done / items.size()) / 1000.0;
    }

    private static String key(Item item) {
        return item.personId() + "|" + item.entitlementKey();
    }
}
