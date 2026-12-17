package iam.provisioning;

import iam.model.Identity;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

/** The set of actions needed to bring one identity's access in line with the role model. */
public final class Plan {

    private final Identity identity;
    private final LocalDate asOf;
    private final List<Action> actions = new ArrayList<>();

    public Plan(Identity identity, LocalDate asOf) {
        this.identity = identity;
        this.asOf = asOf;
    }

    void add(Action action) {
        actions.add(action);
    }

    public Identity identity() {
        return identity;
    }

    public LocalDate asOf() {
        return asOf;
    }

    public List<Action> actions() {
        return List.copyOf(actions);
    }

    public List<Action> blocked() {
        return actions.stream().filter(Action::blocked).toList();
    }

    public boolean empty() {
        return actions.isEmpty();
    }

    public long count(Action.Type type) {
        return actions.stream().filter(a -> a.type() == type && !a.blocked()).count();
    }

    @Override
    public String toString() {
        if (actions.isEmpty()) {
            return identity.personId() + ": no change";
        }
        StringBuilder sb = new StringBuilder(identity.personId() + " (" + identity.displayName()
                + ") as of " + asOf + ":");
        actions.forEach(a -> sb.append("\n    ").append(a));
        return sb.toString();
    }
}
