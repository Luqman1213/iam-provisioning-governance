package iam.feed;

import iam.model.EmploymentType;
import iam.model.Identity;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads the authoritative HR extract.
 *
 * <p>A bad row is rejected with its line number rather than skipped, because a silently dropped
 * leaver keeps their access. Rejections are returned, not thrown, so one broken row does not
 * stop the whole run.
 */
public final class HrFeed {

    public record Result(List<Identity> identities, List<String> rejects) {
        public boolean clean() {
            return rejects.isEmpty();
        }
    }

    private static final List<String> REQUIRED = List.of(
            "person_id", "first_name", "last_name", "department", "job_title",
            "cost_centre", "manager_id", "location", "employment_type", "start_date", "end_date");

    private HrFeed() {
    }

    public static Result read(Path csv) throws IOException {
        List<String> lines = Files.readAllLines(csv, StandardCharsets.UTF_8);
        if (lines.isEmpty()) {
            throw new IllegalArgumentException(csv.getFileName() + ": file is empty");
        }
        List<String> header = split(lines.get(0));
        for (String column : REQUIRED) {
            if (!header.contains(column)) {
                throw new IllegalArgumentException(
                        csv.getFileName() + ": missing column '" + column + "'");
            }
        }
        List<Identity> identities = new ArrayList<>();
        List<String> rejects = new ArrayList<>();
        Map<String, Integer> seen = new LinkedHashMap<>();
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank()) {
                continue;
            }
            int lineNumber = i + 1;
            List<String> values = split(line);
            if (values.size() != header.size()) {
                rejects.add(csv.getFileName() + ":" + lineNumber + ": expected " + header.size()
                        + " fields, found " + values.size());
                continue;
            }
            Map<String, String> row = new LinkedHashMap<>();
            for (int c = 0; c < header.size(); c++) {
                row.put(header.get(c), values.get(c));
            }
            try {
                Identity identity = toIdentity(row);
                Integer first = seen.put(identity.personId(), lineNumber);
                if (first != null) {
                    rejects.add(csv.getFileName() + ":" + lineNumber + ": person "
                            + identity.personId() + " already defined on line " + first);
                    continue;
                }
                identities.add(identity);
            } catch (IllegalArgumentException | DateTimeParseException e) {
                rejects.add(csv.getFileName() + ":" + lineNumber + ": " + e.getMessage());
            }
        }
        return new Result(identities, rejects);
    }

    private static Identity toIdentity(Map<String, String> row) {
        return new Identity(
                row.get("person_id"),
                row.get("first_name"),
                row.get("last_name"),
                row.get("department"),
                row.get("job_title"),
                row.get("cost_centre"),
                blankToNull(row.get("manager_id")),
                row.get("location"),
                EmploymentType.valueOf(row.get("employment_type").trim().toUpperCase()),
                LocalDate.parse(row.get("start_date")),
                row.get("end_date").isBlank() ? null : LocalDate.parse(row.get("end_date")));
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }

    private static List<String> split(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            } else if (c == ',' && !quoted) {
                out.add(field.toString().trim());
                field.setLength(0);
            } else {
                field.append(c);
            }
        }
        out.add(field.toString().trim());
        return out;
    }
}
