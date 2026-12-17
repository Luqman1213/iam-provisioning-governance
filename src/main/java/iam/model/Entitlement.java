package iam.model;

import java.util.Objects;

/**
 * One grantable permission in a target system.
 *
 * @param riskLevel drives approval requirements and how often it must be recertified
 */
public record Entitlement(String system, String name, String description, Risk riskLevel) {

    public Entitlement {
        Objects.requireNonNull(system);
        Objects.requireNonNull(name);
        Objects.requireNonNull(riskLevel);
    }

    public String key() {
        return system + ":" + name;
    }

    public boolean requiresApproval() {
        return riskLevel == Risk.HIGH || riskLevel == Risk.CRITICAL;
    }

    /** Months between recertification reviews. */
    public int reviewIntervalMonths() {
        return switch (riskLevel) {
            case CRITICAL -> 3;
            case HIGH -> 6;
            case MEDIUM -> 12;
            case LOW -> 24;
        };
    }
}
