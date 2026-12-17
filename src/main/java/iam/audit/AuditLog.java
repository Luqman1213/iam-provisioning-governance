package iam.audit;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Append-only record of who changed whose access, when and why.
 *
 * <p>Append-only is the whole point: an audit log an operator can edit proves nothing. Entries
 * are exposed as an unmodifiable view and there is no remove method.
 */
public final class AuditLog {

    public record Entry(Instant at, String actor, String action, String subjectPersonId,
                        String target, String reason) {
        public Entry {
            Objects.requireNonNull(actor);
            Objects.requireNonNull(action);
        }

        public String toCsvRow() {
            return String.join(",", quote(at.toString()), quote(actor), quote(action),
                    quote(subjectPersonId), quote(target), quote(reason));
        }

        private static String quote(String s) {
            String value = s == null ? "" : s;
            return value.contains(",") || value.contains("\"")
                    ? "\"" + value.replace("\"", "\"\"") + "\"" : value;
        }
    }

    private final List<Entry> entries = new ArrayList<>();
    private final java.time.Clock clock;

    public AuditLog() {
        this(java.time.Clock.systemUTC());
    }

    public AuditLog(java.time.Clock clock) {
        this.clock = clock;
    }

    public void record(String actor, String action, String subjectPersonId, String target,
                       String reason) {
        entries.add(new Entry(clock.instant(), actor, action, subjectPersonId, target, reason));
    }

    public List<Entry> entries() {
        return List.copyOf(entries);
    }

    public List<Entry> forPerson(String personId) {
        return entries.stream().filter(e -> personId.equals(e.subjectPersonId())).toList();
    }

    public List<Entry> ofAction(String action) {
        return entries.stream().filter(e -> action.equals(e.action())).toList();
    }

    public String toCsv() {
        StringBuilder sb = new StringBuilder("timestamp,actor,action,person_id,target,reason\n");
        entries.forEach(e -> sb.append(e.toCsvRow()).append('\n'));
        return sb.toString();
    }

    public int size() {
        return entries.size();
    }
}
