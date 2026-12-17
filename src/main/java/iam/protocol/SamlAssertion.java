package iam.protocol;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * Parses and validates a SAML 2.0 assertion: subject, conditions, audience and attributes.
 *
 * <p>The parser is hardened against XXE — external entities and DTDs are switched off and
 * secure processing is on. A SAML parser that is not is a file-read primitive handed to anyone
 * who can post to the assertion consumer endpoint, which is one of the oldest findings in
 * federation.
 *
 * <p>This validates the envelope, not the XML signature. Signature verification needs the
 * identity provider's certificate and belongs with the key material.
 */
public final class SamlAssertion {

    private final String subject;
    private final String issuer;
    private final Instant notBefore;
    private final Instant notOnOrAfter;
    private final List<String> audiences;
    private final Map<String, List<String>> attributes;

    private SamlAssertion(String subject, String issuer, Instant notBefore, Instant notOnOrAfter,
                          List<String> audiences, Map<String, List<String>> attributes) {
        this.subject = subject;
        this.issuer = issuer;
        this.notBefore = notBefore;
        this.notOnOrAfter = notOnOrAfter;
        this.audiences = audiences;
        this.attributes = attributes;
    }

    public static SamlAssertion parse(String xml) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature(
                    "http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature(
                    "http://xml.org/sax/features/external-parameter-entities", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            factory.setNamespaceAware(true);
            DocumentBuilder builder = factory.newDocumentBuilder();
            Document doc = builder.parse(
                    new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));

            String subject = text(doc, "NameID");
            String issuer = text(doc, "Issuer");
            Element conditions = element(doc, "Conditions");
            Instant notBefore = conditions == null ? null
                    : instant(conditions.getAttribute("NotBefore"));
            Instant notOnOrAfter = conditions == null ? null
                    : instant(conditions.getAttribute("NotOnOrAfter"));

            List<String> audiences = new ArrayList<>();
            NodeList audienceNodes = doc.getElementsByTagNameNS("*", "Audience");
            for (int i = 0; i < audienceNodes.getLength(); i++) {
                audiences.add(audienceNodes.item(i).getTextContent().trim());
            }

            Map<String, List<String>> attributes = new LinkedHashMap<>();
            NodeList attributeNodes = doc.getElementsByTagNameNS("*", "Attribute");
            for (int i = 0; i < attributeNodes.getLength(); i++) {
                Element attribute = (Element) attributeNodes.item(i);
                String name = attribute.getAttribute("Name");
                List<String> values = new ArrayList<>();
                NodeList valueNodes = attribute.getElementsByTagNameNS("*", "AttributeValue");
                for (int v = 0; v < valueNodes.getLength(); v++) {
                    values.add(valueNodes.item(v).getTextContent().trim());
                }
                attributes.put(name, values);
            }
            if (subject == null || subject.isBlank()) {
                throw new IllegalArgumentException("assertion has no NameID");
            }
            return new SamlAssertion(subject, issuer, notBefore, notOnOrAfter, audiences,
                    attributes);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("cannot parse SAML assertion: " + e.getMessage(), e);
        }
    }

    /** Validation problems, empty when the assertion may be accepted. */
    public List<String> validate(String expectedIssuer, String expectedAudience, Instant now,
                                 long clockSkewSeconds) {
        List<String> problems = new ArrayList<>();
        if (expectedIssuer != null && !expectedIssuer.equals(issuer)) {
            problems.add("issuer is '" + issuer + "', expected '" + expectedIssuer + "'");
        }
        if (expectedAudience != null && !audiences.contains(expectedAudience)) {
            problems.add("audience " + audiences + " does not contain '" + expectedAudience + "'");
        }
        if (notBefore != null && now.plusSeconds(clockSkewSeconds).isBefore(notBefore)) {
            problems.add("assertion is not valid before " + notBefore);
        }
        if (notOnOrAfter != null && !now.minusSeconds(clockSkewSeconds).isBefore(notOnOrAfter)) {
            problems.add("assertion expired at " + notOnOrAfter);
        }
        return problems;
    }

    public String subject() {
        return subject;
    }

    public String issuer() {
        return issuer;
    }

    public List<String> audiences() {
        return List.copyOf(audiences);
    }

    public Map<String, List<String>> attributes() {
        return Map.copyOf(attributes);
    }

    public List<String> attribute(String name) {
        return attributes.getOrDefault(name, List.of());
    }

    private static Element element(Document doc, String localName) {
        NodeList nodes = doc.getElementsByTagNameNS("*", localName);
        return nodes.getLength() == 0 ? null : (Element) nodes.item(0);
    }

    private static String text(Document doc, String localName) {
        Node node = element(doc, localName);
        return node == null ? null : node.getTextContent().trim();
    }

    private static Instant instant(String value) {
        return value == null || value.isBlank() ? null : Instant.parse(value);
    }
}
