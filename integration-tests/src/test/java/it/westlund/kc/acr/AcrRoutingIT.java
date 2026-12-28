/*
 * Copyright 2026 Joakim Westlund
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Integration test for the native ACR routing (client policies: acr-condition +
 * auth-flow-enforcer). There is no custom Keycloak code: everything is stock.
 *
 * Boots a real Keycloak 26.8.4 container (the image pinned in pom.xml) with the
 * actual poc realm imported (../realm/poc-realm.json), then drives full
 * authorization-code + PKCE logins over HTTP and asserts the resulting acr / amr
 * claims:
 *   - client `postman`:  acr/low -> password (acr=low, amr=pwd);
 *                        acr/high -> identity-first passkey only (passkey-less users
 *                        are denied); default -> X.509
 *   - client `postman-cumulative` (built-in): acr/low -> password (acr=low)
 *   - a password alone never yields acr=high (regression test for #24)
 *   - stock enrolment (kc_action after a low login) gives acr=low, and the new
 *     passkey then gives acr=high, amr=hwk
 *
 * Passkey ceremonies are driven by {@link SoftPasskey}, a software authenticator
 * (P-256 key, "none" attestation), so no browser is needed.
 */
package it.westlund.kc.acr;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.util.stream.Collectors.joining;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AcrRoutingIT {

    private static final String REALM = "poc";
    private static final String REDIRECT = "https://oauth.pstmn.io/v1/callback";
    private static final String ACR_LOW = "http://example.com/loa/low";
    private static final String ACR_HIGH = "http://example.com/loa/high";
    private static final String ACR_X509 = "http://example.com/loa/x509";
    private static final String REGISTER_PASSKEY = "webauthn-register-passwordless";
    private static final String PASSWORD = "Passw0rd-it";

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern FORM_ACTION = Pattern.compile("action=\"([^\"]+)\"");
    private static final Pattern TITLE = Pattern.compile("<title>(.*?)</title>", Pattern.DOTALL);

    private static KeycloakContainer keycloak;

    @BeforeAll
    static void startKeycloak() {
        // The image is pinned once, in pom.xml, and passed in by failsafe.
        String image = Objects.requireNonNull(System.getProperty("keycloak.image"),
                "system property keycloak.image is not set; run via `mvn verify` (scripts/it.sh)");
        keycloak = new KeycloakContainer(image)
                .withRealmImportFile("poc-realm.json");       // the real ../realm/poc-realm.json
        keycloak.start();
    }

    @AfterAll
    static void stopKeycloak() {
        if (keycloak != null) {
            keycloak.stop();
        }
    }

    // --- the assertions ----------------------------------------------------

    @Test
    void exactClient_low_usesPasswordOnly() throws Exception {
        JsonNode idToken = login("postman", ACR_LOW);
        assertEquals(ACR_LOW, idToken.get("acr").asText(), "low path must resolve to the low ACR");
        assertTrue(amr(idToken).contains("pwd"), "low path must be password (amr=pwd)");
    }

    @Test
    void exactClient_default_isX509_notPasswordOrPasskey() throws Exception {
        // The client's default.acr.values is loa/x509, so a request with no acr_values
        // routes to the X.509 subflow. Headless over plain HTTP there is no client
        // certificate, so it cannot complete AND must not fall back to a password /
        // passkey / username form.
        Outcome o = run(new Http(keycloak.getAuthServerUrl()), b64url(random(40)), "postman", null);
        assertNull(o.code(), "default (X.509) cannot complete without a client certificate");
        String p = o.terminalPage().toLowerCase();
        assertFalse(p.contains("name=\"password\""), "default path must go to X.509, not a password form");
        assertFalse(p.contains("name=\"username\""), "default path must go to X.509, not a username form");
    }

    @Test
    void exactClient_high_isIdentityFirst_noPasswordOnFirstPage() throws Exception {
        // The passkey path is now requested explicitly with loa/high. It is
        // identity-first: the FIRST page asks for a username only, never a password.
        String page = authorizePage("postman", ACR_HIGH).toLowerCase();
        assertTrue(page.contains("name=\"username\""), "passkey path must start by asking for a username");
        assertFalse(page.contains("name=\"password\""), "the first (identify) page must have no password field");
    }

    @Test
    void exactClient_high_passkeylessUser_isDenied() throws Exception {
        // alice has no passkey: after the username she is refused by Deny access, with
        // a hint on how to enrol. She is never asked for a password on this path and
        // never shown a passkey registration page.
        Outcome o = run(new Http(keycloak.getAuthServerUrl()), b64url(random(40)), "postman", ACR_HIGH);
        assertNull(o.code(), "a passkey-less user must not complete the passkey path");
        String p = o.terminalPage();
        assertTrue(p.contains("No passkey is registered for this account"),
                "passkey-less user must see the deny message; got: " + find(TITLE, p, "?"));
        assertFalse(p.toLowerCase().contains("attestationobject"), "must not offer passkey registration");
    }

    @Test
    void passwordAlone_neverYieldsHighAcr() throws Exception {
        // Regression test for #24. A passkey-less user (or an attacker holding only her
        // password) takes the loa/high path and registers a brand-new passkey wherever
        // the flow offers one. Up to v1.2.1 the flow asked for the password, forced
        // registration and then issued acr=loa/high with amr=[pwd].
        String user = newUser();
        Http http = new Http(keycloak.getAuthServerUrl());
        String verifier = b64url(random(40));
        Outcome o = run(http, verifier, "postman", ACR_HIGH, user, Map.of(), new SoftPasskey());
        if (o.code() != null) {
            JsonNode idToken = exchange(http, verifier, "postman", o.code());
            assertFalse(ACR_HIGH.equals(idToken.get("acr").asText()) && !amr(idToken).contains("hwk"),
                    "a password-only login was issued acr=loa/high, amr=" + amr(idToken));
        }
        assertNull(o.code(), "the passkey path must not complete without an existing passkey");
    }

    @Test
    void stockEnrolment_givesLowAcr_thenPasskeyLoginGivesHighAcr() throws Exception {
        // Stock enrolment: the app sends a password-authenticated user to
        // kc_action=webauthn-register-passwordless. That login is a loa/low login and
        // must say so. Afterwards the new passkey alone earns loa/high.
        String user = newUser();
        SoftPasskey passkey = new SoftPasskey();

        JsonNode enrol = login("postman", ACR_LOW, user, Map.of("kc_action", REGISTER_PASSKEY), passkey);
        assertTrue(passkey.registered, "kc_action must show the passkey registration page");
        assertEquals(ACR_LOW, enrol.get("acr").asText(), "the enrolment login is a password login");
        assertEquals(List.of("pwd"), amr(enrol));

        JsonNode high = login("postman", ACR_HIGH, user, Map.of(), passkey);
        assertTrue(passkey.asserted, "the passkey path must ask for the passkey");
        assertEquals(ACR_HIGH, high.get("acr").asText(), "a passkey login earns loa/high");
        assertEquals(List.of("hwk"), amr(high), "loa/high must come from the passkey, not a password");
    }

    @Test
    void exactClient_multipleAcrValues_usesHighest() throws Exception {
        // acr_values is a space-separated list. The client policies are ordered low -> high -> x509
        // and the last matching one wins, so "low high" selects high (passkey): the identity-first
        // username page appears, NOT the password form of the low path.
        String page = authorizePage("postman", ACR_LOW + " " + ACR_HIGH).toLowerCase();
        assertTrue(page.contains("name=\"username\""),
                "highest (passkey) path must start with a username prompt");
        assertFalse(page.contains("name=\"password\""),
                "must not be the low/password form (the .min() collapse would have shown it)");
    }

    @Test
    void cumulativeClient_low_usesPasswordOnly() throws Exception {
        JsonNode idToken = login("postman-cumulative", ACR_LOW);
        assertEquals(ACR_LOW, idToken.get("acr").asText());
        assertTrue(amr(idToken).contains("pwd"));
    }

    // --- HTTP auth-code + PKCE driver -------------------------------------

    /** Result of driving a login: either an authorization code, or the terminal page HTML. */
    private record Outcome(String code, String terminalPage) { }

    private String authorizeUrl(String base, String clientId, String acrValues, String challenge) {
        StringBuilder auth = new StringBuilder(base)
                .append("/realms/").append(REALM).append("/protocol/openid-connect/auth")
                .append("?client_id=").append(enc(clientId))
                .append("&response_type=code&scope=openid&state=xyz")
                .append("&redirect_uri=").append(enc(REDIRECT))
                .append("&code_challenge=").append(challenge)
                .append("&code_challenge_method=S256");
        if (acrValues != null) {
            auth.append("&acr_values=").append(enc(acrValues));
        }
        return auth.toString();
    }

    /** Just fetch the first login page for the given client/ACR (no login submitted). */
    private String authorizePage(String clientId, String acrValues) throws Exception {
        String base = keycloak.getAuthServerUrl();
        String challenge = b64url(sha256(b64url(random(40))));
        HttpResponse<String> page = new Http(base).followGet(authorizeUrl(base, clientId, acrValues, challenge));
        assertEquals(200, page.statusCode(), "authorize should render a login page");
        return page.body();
    }

    /** Drive a login as alice (password "alice", no passkey). */
    private Outcome run(Http http, String verifier, String clientId, String acrValues) throws Exception {
        return run(http, verifier, clientId, acrValues, "alice", Map.of(), null);
    }

    /**
     * Drive whatever forms appear (username, password, and with a {@code passkey} also
     * passkey registration and passkey login) until we reach an authorization code or a
     * page we can't fill in. alice's password is "alice"; users from {@link #newUser()}
     * use {@link #PASSWORD}.
     */
    private Outcome run(Http http, String verifier, String clientId, String acrValues, String username,
                        Map<String, String> extraParams, SoftPasskey passkey) throws Exception {
        String base = http.base;
        String password = "alice".equals(username) ? "alice" : PASSWORD;
        StringBuilder url = new StringBuilder(authorizeUrl(base, clientId, acrValues, b64url(sha256(verifier))));
        extraParams.forEach((k, v) -> url.append('&').append(enc(k)).append('=').append(enc(v)));
        String page = http.followGet(url.toString()).body();
        for (int step = 0; step < 6; step++) {
            String body;
            String action;
            if (passkey != null && page.contains("<form id=\"register\"")) {
                action = formAction(page, "register");
                body = passkey.register(page, origin(base));
            } else if (passkey != null && page.contains("<form id=\"webauth\"")) {
                action = formAction(page, "webauth");
                body = passkey.authenticate(page, origin(base));
            } else {
                Matcher am = FORM_ACTION.matcher(page);
                boolean hasForm = am.find();
                boolean hasUser = page.contains("name=\"username\"");
                boolean hasPass = page.contains("name=\"password\"");
                if (!hasForm || (!hasUser && !hasPass)) {
                    return new Outcome(null, page);   // terminal: error / deny / passkey page
                }
                action = unescape(am.group(1));
                StringBuilder b = new StringBuilder("credentialId=");
                if (hasUser) b.append("&username=").append(enc(username));
                if (hasPass) b.append("&password=").append(enc(password));
                body = b.toString();
            }
            String[] adv = advance(http, http.post(action, body));
            if ("code".equals(adv[0])) {
                return new Outcome(adv[1], null);
            }
            page = adv[1];
        }
        throw new AssertionError("Too many login steps without reaching a code or terminal page");
    }

    private JsonNode login(String clientId, String acrValues) throws Exception {
        return login(clientId, acrValues, "alice", Map.of(), null);
    }

    private JsonNode login(String clientId, String acrValues, String username,
                           Map<String, String> extraParams, SoftPasskey passkey) throws Exception {
        String base = keycloak.getAuthServerUrl();
        String verifier = b64url(random(40));
        Http http = new Http(base);
        Outcome o = run(http, verifier, clientId, acrValues, username, extraParams, passkey);
        assertNotNull(o.code(), () -> "expected a token but landed on '"
                + find(TITLE, o.terminalPage(), "?") + "'");
        return exchange(http, verifier, clientId, o.code());
    }

    /** Exchange an authorization code (with its PKCE verifier) and return the decoded ID token. */
    private JsonNode exchange(Http http, String verifier, String clientId, String code) throws Exception {
        String base = http.base;
        String tokenBody = "grant_type=authorization_code&code=" + code
                + "&redirect_uri=" + enc(REDIRECT)
                + "&client_id=" + enc(clientId)
                + "&code_verifier=" + verifier;
        HttpResponse<String> tok = http.post(
                base + "/realms/" + REALM + "/protocol/openid-connect/token", tokenBody);
        assertEquals(200, tok.statusCode(), "token exchange failed: " + tok.body());
        return decodeJwt(MAPPER.readTree(tok.body()).get("id_token").asText());
    }

    /** Follow a post-submit response: return {"code",code} at the callback, else {"page",html}. */
    private String[] advance(Http http, HttpResponse<String> resp) throws Exception {
        int guard = 0;
        while (resp.statusCode() / 100 == 3 && guard++ < 10) {
            String loc = resp.headers().firstValue("location").orElseThrow();
            if (loc.startsWith(REDIRECT)) {
                return new String[]{"code", queryParam(loc, "code")};
            }
            resp = http.get(loc.startsWith("http") ? loc : http.base + loc);
        }
        return new String[]{"page", resp.body()};
    }

    // --- tiny cookie-aware HTTP client (ignores Secure so it works over http) ---

    private static final class Http {
        final HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER).build();
        final Map<String, String> cookies = new LinkedHashMap<>();
        final String base;

        Http(String base) { this.base = base; }

        HttpResponse<String> get(String url) throws Exception {
            HttpResponse<String> r = client.send(HttpRequest.newBuilder(URI.create(url))
                    .header("Cookie", cookieHeader()).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            store(r);
            return r;
        }

        HttpResponse<String> post(String url, String body) throws Exception {
            HttpResponse<String> r = client.send(HttpRequest.newBuilder(URI.create(url))
                    .header("Cookie", cookieHeader())
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                    HttpResponse.BodyHandlers.ofString());
            store(r);
            return r;
        }

        HttpResponse<String> followGet(String url) throws Exception {
            HttpResponse<String> r = get(url);
            int guard = 0;
            while (r.statusCode() / 100 == 3 && guard++ < 10) {
                String loc = r.headers().firstValue("location").orElseThrow();
                r = get(loc.startsWith("http") ? loc : base + loc);
            }
            return r;
        }

        private void store(HttpResponse<?> r) {
            for (String sc : r.headers().allValues("set-cookie")) {
                String first = sc.split(";", 2)[0];
                int eq = first.indexOf('=');
                if (eq > 0) {
                    cookies.put(first.substring(0, eq).trim(), first.substring(eq + 1).trim());
                }
            }
        }

        private String cookieHeader() {
            return cookies.entrySet().stream()
                    .map(e -> e.getKey() + "=" + e.getValue()).collect(joining("; "));
        }
    }

    // --- test users ------------------------------------------------------------

    /**
     * Create a fresh passkey-less user with {@link #PASSWORD}, so tests that register a
     * passkey never change alice (whom the other tests rely on being passkey-less).
     * The full profile is set so Keycloak doesn't ask for it at login.
     */
    private static String newUser() {
        String name = "it-" + UUID.randomUUID().toString().substring(0, 8);
        CredentialRepresentation pw = new CredentialRepresentation();
        pw.setType(CredentialRepresentation.PASSWORD);
        pw.setValue(PASSWORD);
        pw.setTemporary(false);
        UserRepresentation u = new UserRepresentation();
        u.setUsername(name);
        u.setEmail(name + "@example.com");
        u.setFirstName("Integration");
        u.setLastName("Test");
        u.setEmailVerified(true);
        u.setEnabled(true);
        u.setCredentials(List.of(pw));
        try (var resp = keycloak.getKeycloakAdminClient().realm(REALM).users().create(u)) {
            assertEquals(201, resp.getStatus(), "could not create test user " + name);
        }
        return name;
    }

    // --- software passkey ----------------------------------------------------------

    /**
     * A minimal software WebAuthn authenticator: one P-256 key pair, "none" attestation,
     * ES256 assertions. It reads the challenge and RP ID from Keycloak's page and
     * returns the form body the page's JavaScript would have posted.
     */
    private static final class SoftPasskey {
        private static final Pattern CHALLENGE = Pattern.compile("challenge\\s*:\\s*['\"]([^'\"]+)");
        private static final Pattern RP_ID = Pattern.compile("rpId\\s*:\\s*['\"]([^'\"]+)");

        final KeyPair keys;
        final byte[] credentialId = random(16);
        boolean registered;
        boolean asserted;

        SoftPasskey() throws Exception {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            keys = g.generateKeyPair();
        }

        /** Body for Keycloak's passkey registration form (navigator.credentials.create). */
        String register(String page, String origin) throws Exception {
            ECPublicKey pub = (ECPublicKey) keys.getPublic();
            Map<Object, Object> cose = new LinkedHashMap<>();
            cose.put(1, 2);    // kty: EC2
            cose.put(3, -7);   // alg: ES256
            cose.put(-1, 1);   // crv: P-256
            cose.put(-2, coord(pub.getW().getAffineX()));
            cose.put(-3, coord(pub.getW().getAffineY()));
            ByteArrayOutputStream authData = new ByteArrayOutputStream();
            authData.write(sha256Bytes(rpId(page).getBytes(StandardCharsets.UTF_8)));
            authData.write(0x45);                      // flags: user present + verified + attested data
            authData.write(new byte[4]);               // sign count
            authData.write(new byte[16]);              // AAGUID (none)
            authData.write(credentialId.length >> 8);
            authData.write(credentialId.length & 0xff);
            authData.write(credentialId);
            authData.write(Cbor.encode(cose));
            Map<Object, Object> att = new LinkedHashMap<>();
            att.put("fmt", "none");
            att.put("attStmt", Map.of());
            att.put("authData", authData.toByteArray());
            registered = true;
            return form(Map.of(
                    "clientDataJSON", b64url(clientData("webauthn.create", page, origin)),
                    "attestationObject", b64url(Cbor.encode(att)),
                    "publicKeyCredentialId", b64url(credentialId),
                    "authenticatorLabel", "integration-test",
                    "transports", "internal",
                    "authenticatorAttachment", "platform",
                    "error", ""));
        }

        /** Body for Keycloak's passkey login form (navigator.credentials.get). */
        String authenticate(String page, String origin) throws Exception {
            byte[] clientData = clientData("webauthn.get", page, origin);
            ByteArrayOutputStream authData = new ByteArrayOutputStream();
            authData.write(sha256Bytes(rpId(page).getBytes(StandardCharsets.UTF_8)));
            authData.write(0x05);                      // flags: user present + verified
            authData.write(new byte[]{0, 0, 0, 1});    // sign count
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(keys.getPrivate());
            sig.update(authData.toByteArray());
            sig.update(sha256Bytes(clientData));
            asserted = true;
            return form(Map.of(
                    "clientDataJSON", b64url(clientData),
                    "authenticatorData", b64url(authData.toByteArray()),
                    "signature", b64url(sig.sign()),     // DER, as WebAuthn expects for ES256
                    "credentialId", b64url(credentialId),
                    "userHandle", "",
                    "error", ""));
        }

        private static byte[] clientData(String type, String page, String origin) {
            String challenge = find(CHALLENGE, page, null);
            assertNotNull(challenge, "no WebAuthn challenge on the page");
            return ("{\"type\":\"" + type + "\",\"challenge\":\"" + challenge
                    + "\",\"origin\":\"" + origin + "\",\"crossOrigin\":false}")
                    .getBytes(StandardCharsets.UTF_8);
        }

        private static String rpId(String page) {
            String rpId = find(RP_ID, page, null);
            assertNotNull(rpId, "no WebAuthn rpId on the page");
            return rpId;
        }

        /** An EC coordinate as exactly 32 unsigned big-endian bytes. */
        private static byte[] coord(BigInteger v) {
            byte[] raw = v.toByteArray();
            byte[] out = new byte[32];
            int n = Math.min(raw.length, 32);
            System.arraycopy(raw, raw.length - n, out, 32 - n, n);
            return out;
        }

        private static String form(Map<String, String> fields) {
            return fields.entrySet().stream()
                    .map(e -> enc(e.getKey()) + "=" + enc(e.getValue())).collect(joining("&"));
        }
    }

    /** Just enough CBOR (RFC 8949) for WebAuthn: ints, byte strings, text strings and maps. */
    private static final class Cbor {
        static byte[] encode(Object o) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            write(out, o);
            return out.toByteArray();
        }

        private static void write(ByteArrayOutputStream out, Object o) {
            if (o instanceof Integer i) {
                head(out, i >= 0 ? 0 : 1, i >= 0 ? i : -1 - i);
            } else if (o instanceof byte[] b) {
                head(out, 2, b.length);
                out.writeBytes(b);
            } else if (o instanceof String s) {
                byte[] b = s.getBytes(StandardCharsets.UTF_8);
                head(out, 3, b.length);
                out.writeBytes(b);
            } else if (o instanceof Map<?, ?> m) {
                head(out, 5, m.size());
                m.forEach((k, v) -> { write(out, k); write(out, v); });
            } else {
                throw new IllegalArgumentException("unsupported CBOR type: " + o);
            }
        }

        private static void head(ByteArrayOutputStream out, int major, int n) {
            if (n < 24) {
                out.write(major << 5 | n);
            } else if (n < 256) {
                out.write(major << 5 | 24);
                out.write(n);
            } else {
                out.write(major << 5 | 25);
                out.write(n >> 8);
                out.write(n & 0xff);
            }
        }
    }

    // --- helpers -----------------------------------------------------------

    /** scheme://host:port of the server, which the browser would send as the WebAuthn origin. */
    private static String origin(String base) {
        URI u = URI.create(base);
        return u.getScheme() + "://" + u.getHost() + (u.getPort() == -1 ? "" : ":" + u.getPort());
    }

    /** The action URL of the form with the given id. */
    private static String formAction(String page, String formId) {
        Matcher m = Pattern.compile("<form id=\"" + Pattern.quote(formId) + "\"[^>]*action=\"([^\"]+)\"").matcher(page);
        assertTrue(m.find(), "no form '" + formId + "' on the page");
        return unescape(m.group(1));
    }

    private static byte[] sha256Bytes(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    private static List<String> amr(JsonNode idToken) {
        List<String> out = new ArrayList<>();
        JsonNode a = idToken.get("amr");
        if (a != null && a.isArray()) {
            a.forEach(n -> out.add(n.asText()));
        }
        return out;
    }

    private static JsonNode decodeJwt(String jwt) throws Exception {
        String payload = jwt.split("\\.")[1];
        byte[] json = Base64.getUrlDecoder().decode(payload);
        return MAPPER.readTree(json);
    }

    private static String find(Pattern p, String s, String dflt) {
        Matcher m = p.matcher(s);
        return m.find() ? m.group(1) : dflt;
    }

    private static String unescape(String s) {
        return s.replace("&amp;", "&");
    }

    private static String queryParam(String url, String key) {
        for (String kv : url.substring(url.indexOf('?') + 1).split("&")) {
            String[] p = kv.split("=", 2);
            if (p[0].equals(key)) {
                return p[1];
            }
        }
        throw new AssertionError("no '" + key + "' in " + url);
    }

    private static String enc(String s) {
        return java.net.URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static byte[] random(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b;
    }

    private static byte[] sha256(String s) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.US_ASCII));
    }

    private static String b64url(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
}
