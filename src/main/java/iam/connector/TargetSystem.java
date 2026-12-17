package iam.connector;

import iam.model.Account;
import java.util.Collection;
import java.util.Optional;

/**
 * What every connector must provide. Provisioning talks only to this, so adding a system means
 * writing a connector rather than touching the engine.
 */
public interface TargetSystem {

    String name();

    Collection<Account> readAccounts();

    Optional<Account> findAccount(String accountId);

    Account createAccount(String accountId, String ownerPersonId);

    void grant(String accountId, String entitlement);

    void revoke(String accountId, String entitlement);

    void disable(String accountId);

    void enable(String accountId);

    /** Entitlements the system itself offers, used to reject grants of things that do not exist. */
    Collection<String> availableEntitlements();
}
