package iam.protocol;

import iam.model.Identity;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Maps identity and role data into the claims a relying party receives, over OIDC or SAML.
 *
 * <p>Claim mapping is where federation leaks: send the full group list and every application
 * learns the whole org structure. Groups are therefore filtered to the ones the relying party
 * is entitled to see, and that filter is part of the client registration rather than a
 * convention.
 */
public final class ClaimMapper {

    public record Client(String clientId, String audience, Set<String> scopes,
                         Set<String> visibleGroupPrefixes) {
    }

    private final Map<String, Client> clients = new LinkedHashMap<>();

    public ClaimMapper register(Client client) {
        clients.put(client.clientId(), client);
        return this;
    }

    public Client client(String clientId) {
        Client client = clients.get(clientId);
        if (client == null) {
            throw new IllegalArgumentException("unknown client " + clientId);
        }
        return client;
    }

    /** Builds the OIDC ID token claim set for one identity and one relying party. */
    public Map<String, Object> idTokenClaims(String clientId, Identity identity,
                                             Set<String> groups, long issuedAtEpoch,
                                             long lifetimeSeconds) {
        Client client = client(clientId);
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", "https://idp.example.internal");
        claims.put("sub", identity.personId());
        claims.put("aud", client.audience());
        claims.put("iat", issuedAtEpoch);
        claims.put("exp", issuedAtEpoch + lifetimeSeconds);
        if (client.scopes().contains("profile")) {
            claims.put("name", identity.displayName());
            claims.put("preferred_username", identity.uid());
        }
        if (client.scopes().contains("email")) {
            claims.put("email", identity.uid() + "@example.internal");
        }
        if (client.scopes().contains("groups")) {
            claims.put("groups", visibleGroups(client, groups));
        }
        return claims;
    }

    public List<String> visibleGroups(Client client, Set<String> groups) {
        List<String> visible = new ArrayList<>();
        for (String group : groups) {
            for (String prefix : client.visibleGroupPrefixes()) {
                if (group.startsWith(prefix)) {
                    visible.add(group);
                    break;
                }
            }
        }
        return visible;
    }

    /** Checks a requested scope set against what the client is registered for. */
    public List<String> rejectUnregisteredScopes(String clientId, Set<String> requested) {
        Client client = client(clientId);
        List<String> rejected = new ArrayList<>();
        for (String scope : requested) {
            if (!client.scopes().contains(scope)) {
                rejected.add(scope);
            }
        }
        return rejected;
    }

    /** Minimal JSON rendering of a claim set, for logs and tests. */
    public static String toJson(Map<String, Object> claims) {
        StringBuilder sb = new StringBuilder("{");
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, Object> e : claims.entrySet()) {
            parts.add("\"" + e.getKey() + "\": " + value(e.getValue()));
        }
        return sb.append(String.join(", ", parts)).append("}").toString();
    }

    private static String value(Object v) {
        if (v instanceof Number || v instanceof Boolean) {
            return String.valueOf(v);
        }
        if (v instanceof List<?> list) {
            List<String> parts = new ArrayList<>();
            list.forEach(x -> parts.add(value(x)));
            return "[" + String.join(", ", parts) + "]";
        }
        return "\"" + String.valueOf(v).replace("\"", "\\\"") + "\"";
    }
}
