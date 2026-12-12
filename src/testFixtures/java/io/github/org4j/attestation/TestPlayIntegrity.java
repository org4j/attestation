package io.github.org4j.attestation;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.webauthn4j.util.MessageDigestUtil;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Google's Play Integrity API on this machine, decoding the tokens {@link #token} gives: set the
 * app's play-integrity {@link #url()} and {@link #credentials()}, with {@link
 * TestAttestations#PACKAGE} and {@link TestAttestations#SIGNER} as the app's.
 */
public final class TestPlayIntegrity {

  private static final Pattern TOKEN = Pattern.compile("\"integrityToken\"\\s*:\\s*\"([^\"]+)\"");
  private static final Map<String, String> VERDICTS = new ConcurrentHashMap<>();
  private static final HttpServer GOOGLE = start();

  /** What Play Integrity says about the app and the phone a token came from. */
  public record Verdict(
      String packageName,
      String recognition,
      byte[] signer,
      long appVersion,
      List<String> device,
      Instant issued) {

    public static Verdict app() {
      return new Verdict(
          TestAttestations.PACKAGE,
          "PLAY_RECOGNIZED",
          TestAttestations.SIGNER,
          2,
          List.of("MEETS_BASIC_INTEGRITY", "MEETS_DEVICE_INTEGRITY"),
          Instant.now());
    }

    public Verdict packageName(String name) {
      return new Verdict(name, recognition, signer, appVersion, device, issued);
    }

    public Verdict unrecognized() {
      return new Verdict(packageName, "UNRECOGNIZED_VERSION", signer, appVersion, device, issued);
    }

    public Verdict signer(byte[] digest) {
      return new Verdict(packageName, recognition, digest, appVersion, device, issued);
    }

    public Verdict appVersion(long version) {
      return new Verdict(packageName, recognition, signer, version, device, issued);
    }

    // An unlocked bootloader or a changed system leaves only the basic verdict.
    public Verdict unlocked() {
      return new Verdict(
          packageName, recognition, signer, appVersion, List.of("MEETS_BASIC_INTEGRITY"), issued);
    }

    public Verdict issued(Instant at) {
      return new Verdict(packageName, recognition, signer, appVersion, device, at);
    }
  }

  public static String url() {
    return "http://localhost:" + GOOGLE.getAddress().getPort();
  }

  /** A service account's key, as Google gives it, whose tokens this Google takes. */
  public static String credentials() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
      generator.initialize(2048);
      String key =
          "-----BEGIN PRIVATE KEY-----\\n"
              + Base64.getEncoder()
                  .encodeToString(generator.generateKeyPair().getPrivate().getEncoded())
              + "\\n-----END PRIVATE KEY-----\\n";
      return """
          {"type":"service_account","project_id":"test","private_key_id":"test",\
          "private_key":"%s","client_email":"integrity@test.iam.gserviceaccount.com",\
          "client_id":"1","token_uri":"%s/token"}"""
          .formatted(key, url());
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** A token Google decodes to {@link Verdict#app()}, made for the request's text. */
  public static String token(String request) {
    return token(request, Verdict.app());
  }

  public static String token(String request, Verdict verdict) {
    String token = UUID.randomUUID().toString();
    VERDICTS.put(
        token,
        payload(
            MessageDigestUtil.createSHA256().digest(request.getBytes(StandardCharsets.UTF_8)),
            verdict));
    return token;
  }

  private static String payload(byte[] requestHash, Verdict verdict) {
    return """
        {"tokenPayloadExternal":{\
        "requestDetails":{"requestPackageName":"%s","requestHash":"%s","timestampMillis":"%d"},\
        "appIntegrity":{"appRecognitionVerdict":"%s","packageName":"%s",\
        "certificateSha256Digest":["%s"],"versionCode":"%d"},\
        "deviceIntegrity":{"deviceRecognitionVerdict":[%s]},\
        "accountDetails":{"appLicensingVerdict":"LICENSED"}}}"""
        .formatted(
            verdict.packageName(),
            Base64.getUrlEncoder().withoutPadding().encodeToString(requestHash),
            verdict.issued().toEpochMilli(),
            verdict.recognition(),
            verdict.packageName(),
            Base64.getUrlEncoder().withoutPadding().encodeToString(verdict.signer()),
            verdict.appVersion(),
            verdict.device().stream()
                .map(label -> "\"" + label + "\"")
                .collect(Collectors.joining(",")));
  }

  private static HttpServer start() {
    try {
      HttpServer google = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
      google.createContext(
          "/token",
          exchange ->
              answer(
                  exchange,
                  200,
                  "{\"access_token\":\"test\",\"token_type\":\"Bearer\",\"expires_in\":3600}"));
      google.createContext(
          "/v1/",
          exchange -> {
            Matcher token =
                TOKEN.matcher(
                    new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String verdict = token.find() ? VERDICTS.get(token.group(1)) : null;
            if (verdict == null) {
              answer(exchange, 400, "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}");
            } else {
              answer(exchange, 200, verdict);
            }
          });
      google.start();
      return google;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static void answer(HttpExchange exchange, int status, String body) throws IOException {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().add("Content-Type", "application/json");
    exchange.sendResponseHeaders(status, bytes.length);
    exchange.getResponseBody().write(bytes);
    exchange.close();
  }

  private TestPlayIntegrity() {}
}
