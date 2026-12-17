package iam.provisioning;

/** One provisioning operation, or one that was refused and why. */
public record Action(Type type, String system, String accountId, String entitlementKey,
                     String reason, boolean blocked) {

    public enum Type { CREATE_ACCOUNT, ENABLE_ACCOUNT, DISABLE_ACCOUNT, GRANT, REVOKE }

    public static Action create(String system, String accountId, String personId) {
        return new Action(Type.CREATE_ACCOUNT, system, accountId, null,
                "identity " + personId + " requires an account", false);
    }

    public static Action enable(String system, String accountId) {
        return new Action(Type.ENABLE_ACCOUNT, system, accountId, null, "identity is active again",
                false);
    }

    public static Action disable(String system, String accountId) {
        return new Action(Type.DISABLE_ACCOUNT, system, accountId, null,
                "identity is no longer active", false);
    }

    public static Action grant(String system, String accountId, String key) {
        return new Action(Type.GRANT, system, accountId, key, "granted by role model", false);
    }

    public static Action revoke(String system, String accountId, String key, String reason) {
        return new Action(Type.REVOKE, system, accountId, key, reason, false);
    }

    public static Action blocked(String system, String accountId, String key, String reason) {
        return new Action(Type.GRANT, system, accountId, key, reason, true);
    }

    @Override
    public String toString() {
        String what = entitlementKey == null ? system + ":" + accountId : entitlementKey;
        return (blocked ? "BLOCKED " : "") + type + " " + what + " (" + reason + ")";
    }
}
