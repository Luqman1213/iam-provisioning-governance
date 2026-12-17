package iam.connector;

/**
 * A small RFC 4515 filter parser: {@code (&(objectClass=groupOfNames)(cn=app-*))}.
 *
 * <p>Written by hand so the directory connector can be tested without a server. It supports
 * and, or, not, equality, presence and a trailing wildcard, which is what provisioning filters
 * actually use.
 */
public final class LdapFilterParser {

    public interface Node {
        boolean matches(LdapDirectory.Entry entry);
    }

    private final String filter;
    private int position;

    private LdapFilterParser(String filter) {
        this.filter = filter;
    }

    public static Node parse(String filter) {
        LdapFilterParser parser = new LdapFilterParser(filter.trim());
        Node node = parser.parseFilter();
        if (parser.position != parser.filter.length()) {
            throw new IllegalArgumentException(
                    "trailing characters in filter at position " + parser.position);
        }
        return node;
    }

    private Node parseFilter() {
        expect('(');
        char c = peek();
        Node node;
        if (c == '&' || c == '|') {
            position++;
            java.util.List<Node> children = new java.util.ArrayList<>();
            while (peek() == '(') {
                children.add(parseFilter());
            }
            if (children.isEmpty()) {
                throw new IllegalArgumentException("empty " + c + " filter");
            }
            node = c == '&'
                    ? e -> children.stream().allMatch(n -> n.matches(e))
                    : e -> children.stream().anyMatch(n -> n.matches(e));
        } else if (c == '!') {
            position++;
            Node inner = parseFilter();
            node = e -> !inner.matches(e);
        } else {
            node = parseSimple();
        }
        expect(')');
        return node;
    }

    private Node parseSimple() {
        int eq = filter.indexOf('=', position);
        int close = filter.indexOf(')', position);
        if (eq < 0 || close < 0 || eq > close) {
            throw new IllegalArgumentException("malformed filter near position " + position);
        }
        String attribute = filter.substring(position, eq).trim().toLowerCase();
        String value = filter.substring(eq + 1, close).trim();
        position = close;
        if (attribute.isEmpty()) {
            throw new IllegalArgumentException("filter with no attribute at position " + position);
        }
        if (value.equals("*")) {
            return e -> !e.attribute(attribute).isEmpty()
                    || (attribute.equals("objectclass") && !e.objectClasses().isEmpty());
        }
        if (value.endsWith("*")) {
            String prefix = value.substring(0, value.length() - 1).toLowerCase();
            return e -> values(e, attribute).stream()
                    .anyMatch(v -> v.toLowerCase().startsWith(prefix));
        }
        return e -> values(e, attribute).stream().anyMatch(v -> v.equalsIgnoreCase(value));
    }

    private static java.util.Set<String> values(LdapDirectory.Entry entry, String attribute) {
        if (attribute.equals("objectclass")) {
            return entry.objectClasses();
        }
        if (attribute.equals("dn")) {
            return java.util.Set.of(entry.dn());
        }
        return entry.attribute(attribute);
    }

    private char peek() {
        if (position >= filter.length()) {
            throw new IllegalArgumentException("unexpected end of filter");
        }
        return filter.charAt(position);
    }

    private void expect(char c) {
        if (position >= filter.length() || filter.charAt(position) != c) {
            throw new IllegalArgumentException(
                    "expected '" + c + "' at position " + position + " in " + filter);
        }
        position++;
    }
}
