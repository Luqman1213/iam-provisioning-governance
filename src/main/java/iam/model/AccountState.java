package iam.model;

/**
 * Account lifecycle. Disabling and deleting are deliberately separate: a leaver's account is
 * disabled immediately and deleted only after the retention period, because deleting it at once
 * destroys the audit trail and breaks the ownership of whatever it created.
 */
public enum AccountState {
    ACTIVE,
    DISABLED,
    DELETED
}
