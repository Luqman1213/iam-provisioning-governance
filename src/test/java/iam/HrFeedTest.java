package iam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import iam.feed.HrFeed;
import iam.feed.Lifecycle;
import iam.model.Identity;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class HrFeedTest {

    private static final Path DATA = Path.of("data");
    private static final LocalDate AS_OF = LocalDate.of(2026, 12, 17);

    @Test
    void readsACleanFeed() throws IOException {
        HrFeed.Result result = HrFeed.read(DATA.resolve("hr_2026_12.csv"));
        assertTrue(result.clean());
        assertEquals(11, result.identities().size());
        Identity anna = result.identities().get(0);
        assertEquals("P1001", anna.personId());
        assertEquals("a.businger", anna.uid());
        assertEquals("Anna Businger", anna.displayName());
    }

    @Test
    void rejectsEveryBadRowWithALineNumberAndKeepsTheGoodOne() throws IOException {
        HrFeed.Result result = HrFeed.read(DATA.resolve("hr_broken.csv"));
        assertEquals(1, result.identities().size());
        assertEquals(5, result.rejects().size());
        assertTrue(result.rejects().stream().allMatch(r -> r.contains("hr_broken.csv:")));
        assertTrue(result.rejects().stream().anyMatch(r -> r.contains("already defined")));
        assertTrue(result.rejects().stream().anyMatch(r -> r.contains("ROBOT")));
        assertTrue(result.rejects().stream().anyMatch(r -> r.contains("precedes start date")));
    }

    @Test
    void missingColumnStopsTheWholeFeed(@TempDir Path dir) throws IOException {
        Path csv = dir.resolve("bad.csv");
        Files.writeString(csv, "person_id,first_name\nP1,Ann\n");
        IllegalArgumentException e =
                assertThrows(IllegalArgumentException.class, () -> HrFeed.read(csv));
        assertTrue(e.getMessage().contains("missing column"));
    }

    @Test
    void uidStripsAccentsAndPunctuation() {
        Identity i = new Identity("P1", "Émile", "O'Brien-Müller", "Eng", "Dev", "CC", null,
                "Zug", iam.model.EmploymentType.EMPLOYEE, LocalDate.of(2020, 1, 1), null);
        assertEquals("e.obrien-muller".replace("-", ""), i.uid());
    }

    @Test
    void detectsJoinerMoverLeaver() throws IOException {
        List<Identity> before = HrFeed.read(DATA.resolve("hr_2026_11.csv")).identities();
        List<Identity> after = HrFeed.read(DATA.resolve("hr_2026_12.csv")).identities();
        List<Lifecycle.Event> events = Lifecycle.diff(before, after, AS_OF);

        assertEquals(1, events.stream().filter(e -> e.kind() == Lifecycle.Kind.JOINER).count());
        assertEquals(2, events.stream().filter(e -> e.kind() == Lifecycle.Kind.MOVER).count());
        assertEquals(1, events.stream().filter(e -> e.kind() == Lifecycle.Kind.LEAVER).count());

        Lifecycle.Event mover = events.stream()
                .filter(e -> e.identity().personId().equals("P1001")).findFirst().orElseThrow();
        assertEquals(Lifecycle.Kind.MOVER, mover.kind());
        assertTrue(mover.changes().containsKey("department"));
        assertEquals("Finance", mover.changes().get("department")[0]);
        assertEquals("Procurement", mover.changes().get("department")[1]);
    }

    @Test
    void vanishingFromTheFeedIsALeaverNotSilence() {
        Identity someone = new Identity("P9", "Gone", "Missing", "Eng", "Dev", "CC", null, "Zug",
                iam.model.EmploymentType.EMPLOYEE, LocalDate.of(2020, 1, 1), null);
        List<Lifecycle.Event> events = Lifecycle.diff(List.of(someone), List.of(), AS_OF);
        assertEquals(1, events.size());
        assertEquals(Lifecycle.Kind.LEAVER, events.get(0).kind());
    }

    @Test
    void returningAfterAnEndDateIsARehire() {
        Identity left = new Identity("P9", "Back", "Again", "Eng", "Dev", "CC", null, "Zug",
                iam.model.EmploymentType.EMPLOYEE, LocalDate.of(2020, 1, 1),
                LocalDate.of(2026, 1, 31));
        Identity returned = new Identity("P9", "Back", "Again", "Eng", "Dev", "CC", null, "Zug",
                iam.model.EmploymentType.EMPLOYEE, LocalDate.of(2020, 1, 1), null);
        List<Lifecycle.Event> events = Lifecycle.diff(List.of(left), List.of(returned), AS_OF);
        assertEquals(Lifecycle.Kind.REHIRE, events.get(0).kind());
    }

    @Test
    void anEndDateBeforeTheStartDateIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> new Identity("P9", "A", "B", "Eng",
                "Dev", "CC", null, "Zug", iam.model.EmploymentType.EMPLOYEE,
                LocalDate.of(2024, 1, 1), LocalDate.of(2023, 1, 1)));
    }
}
