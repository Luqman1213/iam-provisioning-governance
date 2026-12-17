package iam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import iam.model.EmploymentType;
import iam.model.Identity;
import iam.protocol.ClaimMapper;
import iam.protocol.SamlAssertion;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ProtocolTest {

    private static final Instant NOW = Instant.parse("2026-12-17T08:05:00Z");

    private static final String ASSERTION = """
            <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0">
              <saml:Issuer>https://idp.example.internal</saml:Issuer>
              <saml:Subject><saml:NameID>c.pfister</saml:NameID></saml:Subject>
              <saml:Conditions NotBefore="2026-12-17T07:55:00Z"
                               NotOnOrAfter="2026-12-17T08:30:00Z">
                <saml:AudienceRestriction>
                  <saml:Audience>urn:app:timesheets</saml:Audience>
                </saml:AudienceRestriction>
              </saml:Conditions>
              <saml:AttributeStatement>
                <saml:Attribute Name="groups">
                  <saml:AttributeValue>eng-repos</saml:AttributeValue>
                  <saml:AttributeValue>all-staff</saml:AttributeValue>
                </saml:Attribute>
              </saml:AttributeStatement>
            </saml:Assertion>
            """;

    @Test
    void parsesSubjectIssuerAudienceAndAttributes() {
        SamlAssertion a = SamlAssertion.parse(ASSERTION);
        assertEquals("c.pfister", a.subject());
        assertEquals("https://idp.example.internal", a.issuer());
        assertEquals(List.of("urn:app:timesheets"), a.audiences());
        assertEquals(List.of("eng-repos", "all-staff"), a.attribute("groups"));
    }

    @Test
    void aValidAssertionHasNoProblems() {
        assertEquals(List.of(), SamlAssertion.parse(ASSERTION)
                .validate("https://idp.example.internal", "urn:app:timesheets", NOW, 60));
    }

    @Test
    void wrongAudienceIssuerAndExpiryAreAllCaught() {
        SamlAssertion a = SamlAssertion.parse(ASSERTION);
        assertTrue(a.validate("https://idp.example.internal", "urn:app:payroll", NOW, 60)
                .get(0).contains("audience"));
        assertTrue(a.validate("https://evil.example", "urn:app:timesheets", NOW, 60)
                .get(0).contains("issuer"));
        assertTrue(a.validate("https://idp.example.internal", "urn:app:timesheets",
                NOW.plusSeconds(3600), 60).get(0).contains("expired"));
        assertTrue(a.validate("https://idp.example.internal", "urn:app:timesheets",
                Instant.parse("2026-12-17T07:00:00Z"), 60).get(0).contains("not valid before"));
    }

    @Test
    void clockSkewIsAllowedButBounded() {
        SamlAssertion a = SamlAssertion.parse(ASSERTION);
        Instant justAfter = Instant.parse("2026-12-17T08:30:30Z");
        assertEquals(List.of(), a.validate(null, null, justAfter, 60));
        assertFalse(a.validate(null, null, justAfter, 5).isEmpty());
    }

    @Test
    void theParserRefusesADoctypeSoXxeCannotBeUsed() {
        String xxe = """
                <?xml version="1.0"?>
                <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
                <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
                  <saml:Subject><saml:NameID>&xxe;</saml:NameID></saml:Subject>
                </saml:Assertion>
                """;
        assertThrows(IllegalArgumentException.class, () -> SamlAssertion.parse(xxe));
    }

    @Test
    void anAssertionWithoutANameIdIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> SamlAssertion.parse(
                "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"/>"));
        assertThrows(IllegalArgumentException.class, () -> SamlAssertion.parse("not xml"));
    }

    // ---------------------------------------------------------------- OIDC
    private static final Identity CARLA = new Identity("P1003", "Carla", "Pfister",
            "Engineering", "Team Lead", "CC-200", "P1901", "Zurich", EmploymentType.EMPLOYEE,
            LocalDate.of(2023, 1, 15), null);

    private static ClaimMapper mapper() {
        return new ClaimMapper().register(new ClaimMapper.Client("timesheets",
                "urn:app:timesheets", Set.of("openid", "profile", "groups"), Set.of("eng-")));
    }

    @Test
    void groupsAreFilteredToWhatTheClientMaySee() {
        var claims = mapper().idTokenClaims("timesheets", CARLA,
                Set.of("all-staff", "eng-repos", "finance-reporting"), 1000, 3600);
        List<?> groups = (List<?>) claims.get("groups");
        assertTrue(groups.contains("eng-repos"));
        assertFalse(groups.contains("finance-reporting"),
                "a timesheet app must not learn the finance group membership");
        assertFalse(groups.contains("all-staff"));
    }

    @Test
    void scopesControlWhichClaimsAppear() {
        ClaimMapper mapper = new ClaimMapper().register(new ClaimMapper.Client("minimal",
                "urn:app:minimal", Set.of("openid"), Set.of()));
        var claims = mapper.idTokenClaims("minimal", CARLA, Set.of("eng-repos"), 1000, 3600);
        assertFalse(claims.containsKey("name"));
        assertFalse(claims.containsKey("groups"));
        assertEquals("P1003", claims.get("sub"));
        assertEquals(4600L, claims.get("exp"));
    }

    @Test
    void unregisteredScopesAreRejected() {
        assertEquals(List.of("payroll.read"), mapper()
                .rejectUnregisteredScopes("timesheets", Set.of("openid", "payroll.read")));
    }

    @Test
    void anUnknownClientIsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> mapper().idTokenClaims("nope", CARLA, Set.of(), 1000, 3600));
    }

    @Test
    void claimsSerialiseToJson() {
        String json = ClaimMapper.toJson(mapper()
                .idTokenClaims("timesheets", CARLA, Set.of("eng-repos"), 1000, 3600));
        assertTrue(json.startsWith("{\"iss\":"));
        assertTrue(json.contains("\"groups\": [\"eng-repos\"]"));
        assertTrue(json.contains("\"iat\": 1000"));
    }
}
