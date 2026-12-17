package iam.model;

import java.time.LocalDate;
import java.util.Objects;

/**
 * A person as the HR system knows them. The authoritative source for identity data.
 *
 * <p>Everything downstream is derived from this: accounts are created because an identity
 * exists, entitlements are granted because of its attributes, and accounts are disabled because
 * it left. An IAM system that lets an account outlive its identity is how orphan accounts
 * appear, which is the first finding in every access audit.
 */
public record Identity(
        String personId,
        String firstName,
        String lastName,
        String department,
        String jobTitle,
        String costCentre,
        String managerId,
        String location,
        EmploymentType employmentType,
        LocalDate startDate,
        LocalDate endDate) {

    public Identity {
        Objects.requireNonNull(personId, "personId");
        Objects.requireNonNull(startDate, "startDate");
        if (personId.isBlank()) {
            throw new IllegalArgumentException("personId must not be blank");
        }
        if (endDate != null && endDate.isBefore(startDate)) {
            throw new IllegalArgumentException(
                    "end date " + endDate + " precedes start date " + startDate);
        }
    }

    public String displayName() {
        return firstName + " " + lastName;
    }

    /** uid in the form f.lastname, lower case, without accents or spaces. */
    public String uid() {
        String raw = (firstName.charAt(0) + "." + lastName).toLowerCase();
        return java.text.Normalizer.normalize(raw, java.text.Normalizer.Form.NFD)
                .replaceAll("[^\\p{ASCII}]", "")
                .replaceAll("[^a-z0-9.]", "");
    }

    public boolean activeOn(LocalDate date) {
        return !date.isBefore(startDate) && (endDate == null || !date.isAfter(endDate));
    }

    /** External staff get shorter review cycles and no inherited birthright access. */
    public boolean external() {
        return employmentType != EmploymentType.EMPLOYEE;
    }
}
