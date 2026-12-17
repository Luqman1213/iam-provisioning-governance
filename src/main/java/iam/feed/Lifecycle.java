package iam.feed;

import iam.model.Identity;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Joiner, mover and leaver detection by comparing two HR extracts.
 *
 * <p>This is the heart of provisioning. A mover is the case most systems get wrong: the new
 * access is granted and the old access is never taken away, so after three internal transfers a
 * person holds the combined rights of four jobs. Every mover event therefore carries the
 * attributes that changed, so the provisioning engine can revoke as well as grant.
 */
public final class Lifecycle {

    public enum Kind { JOINER, MOVER, LEAVER, REHIRE }

    public record Event(Kind kind, Identity identity, Map<String, String[]> changes,
                        LocalDate effective) {
        public Event {
            Objects.requireNonNull(kind);
            Objects.requireNonNull(identity);
            changes = changes == null ? Map.of() : Map.copyOf(changes);
        }

        @Override
        public String toString() {
            String detail = changes.isEmpty() ? "" : " " + changes.entrySet().stream()
                    .map(e -> e.getKey() + ": " + e.getValue()[0] + " -> " + e.getValue()[1])
                    .reduce((a, b) -> a + ", " + b).orElse("");
            return kind + " " + identity.personId() + " (" + identity.displayName() + ")" + detail;
        }
    }

    private Lifecycle() {
    }

    public static List<Event> diff(List<Identity> previous, List<Identity> current, LocalDate asOf) {
        Map<String, Identity> before = index(previous);
        Map<String, Identity> after = index(current);
        List<Event> events = new ArrayList<>();

        for (Identity now : current) {
            Identity was = before.get(now.personId());
            if (was == null) {
                events.add(new Event(Kind.JOINER, now, Map.of(), now.startDate()));
                continue;
            }
            boolean wasLeaver = was.endDate() != null && !was.activeOn(asOf);
            if (wasLeaver && now.activeOn(asOf)) {
                events.add(new Event(Kind.REHIRE, now, Map.of(), asOf));
                continue;
            }
            Map<String, String[]> changes = attributeChanges(was, now);
            if (!changes.isEmpty()) {
                events.add(new Event(Kind.MOVER, now, changes, asOf));
            }
            if (now.endDate() != null && !now.activeOn(asOf)) {
                events.add(new Event(Kind.LEAVER, now, Map.of(), now.endDate()));
            }
        }
        for (Identity was : previous) {
            if (!after.containsKey(was.personId())) {
                // Disappearing from the feed is treated as a leaver, never as "no longer our
                // problem": the account still exists in the target systems.
                events.add(new Event(Kind.LEAVER, was, Map.of(), asOf));
            }
        }
        return events;
    }

    private static Map<String, String[]> attributeChanges(Identity was, Identity now) {
        Map<String, String[]> changes = new LinkedHashMap<>();
        compare(changes, "department", was.department(), now.department());
        compare(changes, "jobTitle", was.jobTitle(), now.jobTitle());
        compare(changes, "costCentre", was.costCentre(), now.costCentre());
        compare(changes, "managerId", was.managerId(), now.managerId());
        compare(changes, "location", was.location(), now.location());
        compare(changes, "employmentType", was.employmentType().name(), now.employmentType().name());
        return changes;
    }

    private static void compare(Map<String, String[]> out, String field, String was, String now) {
        if (!Objects.equals(was, now)) {
            out.put(field, new String[] {String.valueOf(was), String.valueOf(now)});
        }
    }

    private static Map<String, Identity> index(List<Identity> identities) {
        Map<String, Identity> map = new LinkedHashMap<>();
        identities.forEach(i -> map.put(i.personId(), i));
        return map;
    }
}
