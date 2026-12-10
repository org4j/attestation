package io.github.org4j.attestation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import io.github.org4j.attestation.TestAttestations.Android;
import io.github.org4j.attestation.TestAttestations.Attested;
import io.github.org4j.attestation.config.AttestationAutoConfiguration;
import io.github.org4j.attestation.enums.AttestationExceptionStatus;
import io.github.org4j.attestation.enums.Platform;
import io.github.org4j.attestation.service.KeyAttestation;
import io.github.org4j.attestation.service.KeyAttestations;
import io.github.org4j.attestation.service.impl.AndroidKeyAttestation;
import io.github.org4j.attestation.service.impl.AppleAppAttestation;
import io.github.org4j.error.exception.GeneralException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.function.Function;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class KeyAttestationTest {

  private static final Function<PublicKey, byte[]> CHALLENGE = PublicKey::getEncoded;
  private static HttpServer google;

  private final ApplicationContextRunner app =
      new ApplicationContextRunner()
          .withConfiguration(AutoConfigurations.of(AttestationAutoConfiguration.class))
          .withPropertyValues(
              "org4j.attestation.android.roots=" + TestAttestations.androidRoots(),
              "org4j.attestation.android.package-name=" + TestAttestations.PACKAGE,
              "org4j.attestation.android.signers=AB" + ":AB".repeat(31),
              "org4j.attestation.android.min-app-version=2",
              "org4j.attestation.android.min-os-version=15",
              "org4j.attestation.android.min-patch-level=202601",
              "org4j.attestation.android.revocation-url=" + googleUrl(),
              "org4j.attestation.apple.root=" + TestAttestations.appleRoot(),
              "org4j.attestation.apple.app-id=" + TestAttestations.APP_ID,
              "org4j.attestation.apple.min-os-version=17.0");

  @BeforeAll
  static void startGoogle() throws Exception {
    google = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
    byte[] list = TestAttestations.revocationList().getBytes(StandardCharsets.UTF_8);
    google.createContext(
        "/attestation/status",
        exchange -> {
          exchange.getResponseHeaders().add("Content-Type", "application/json");
          exchange.sendResponseHeaders(200, list.length);
          exchange.getResponseBody().write(list);
          exchange.close();
        });
    google.start();
  }

  @AfterAll
  static void stopGoogle() {
    google.stop(0);
  }

  @Test
  void anAndroidKeyOfTheAppOnALockedUpToDatePhoneIsAccepted() throws Exception {
    Attested attested = TestAttestations.android(CHALLENGE);

    app.run(
        context ->
            assertThatCode(() -> verify(context.getBean(AndroidKeyAttestation.class), attested))
                .doesNotThrowAnyException());
  }

  @Test
  void anAndroidAttestationOffInAnyWayIsRefused() throws Exception {
    Instant now = Instant.now();
    Attested[] refused = {
      TestAttestations.android(CHALLENGE, Android.app().unlocked()),
      TestAttestations.android(CHALLENGE, Android.app().packageName("com.other.app")),
      TestAttestations.android(CHALLENGE, Android.app().signer(new byte[] {1})),
      TestAttestations.android(CHALLENGE, Android.app().appVersion(1)),
      TestAttestations.android(CHALLENGE, Android.app().osVersion(140_000)),
      TestAttestations.android(CHALLENGE, Android.app().patchLevel(202_512)),
      TestAttestations.android(CHALLENGE, Android.app().created(now.minusSeconds(600))),
      TestAttestations.android(CHALLENGE, Android.app().created(now.plusSeconds(600))),
      TestAttestations.android(CHALLENGE, Android.app().revokedRoot()),
      TestAttestations.android(key -> new byte[32])
    };

    app.run(
        context -> {
          AndroidKeyAttestation android = context.getBean(AndroidKeyAttestation.class);
          for (Attested attested : refused) {
            refused(
                () -> verify(android, attested), AttestationExceptionStatus.ATTESTATION_REFUSED);
          }
        });
  }

  @Test
  void withoutGooglesListAndroidAttestationsWait() throws Exception {
    Attested attested = TestAttestations.android(CHALLENGE);

    app.withPropertyValues("org4j.attestation.android.revocation-url=http://localhost:1/none")
        .run(
            context ->
                refused(
                    () -> verify(context.getBean(AndroidKeyAttestation.class), attested),
                    AttestationExceptionStatus.ATTESTATION_UNAVAILABLE));
  }

  @Test
  void anAppAttestKeyOfTheAppOnAnUpToDateIphoneIsAccepted() throws Exception {
    Attested attested = TestAttestations.apple(newPair(), CHALLENGE);

    app.run(
        context ->
            assertThatCode(() -> verify(context.getBean(AppleAppAttestation.class), attested))
                .doesNotThrowAnyException());
  }

  @Test
  void anAppAttestAttestationOffInAnyWayIsRefused() throws Exception {
    Attested[] refused = {
      TestAttestations.apple(newPair(), CHALLENGE, "-1M", "16.7.10"),
      TestAttestations.apple(newPair(), CHALLENGE, "-1H", "26.0"),
      TestAttestations.apple(newPair(), key -> new byte[32])
    };

    app.run(
        context -> {
          AppleAppAttestation apple = context.getBean(AppleAppAttestation.class);
          for (Attested attested : refused) {
            refused(() -> verify(apple, attested), AttestationExceptionStatus.ATTESTATION_REFUSED);
          }
        });
  }

  @Test
  void eachPlatformFindsItsOwnVerifier() {
    app.run(
        context -> {
          KeyAttestations attestations = context.getBean(KeyAttestations.class);
          assertThat(attestations.find(Platform.ANDROID))
              .containsSame(context.getBean(AndroidKeyAttestation.class));
          assertThat(attestations.find(Platform.IOS))
              .containsSame(context.getBean(AppleAppAttestation.class));
        });
  }

  @Test
  void aPlatformWithoutItsSettingsHasNoVerifier() {
    new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(AttestationAutoConfiguration.class))
        .run(
            context -> {
              assertThat(context).doesNotHaveBean(AndroidKeyAttestation.class);
              assertThat(context).doesNotHaveBean(AppleAppAttestation.class);
              assertThat(context.getBean(KeyAttestations.class).find(Platform.ANDROID)).isEmpty();
            });
  }

  private static void verify(KeyAttestation verifier, Attested attested) {
    verifier.verify(
        attested.device().getPublic(),
        attested.attestation(),
        CHALLENGE.apply(attested.device().getPublic()));
  }

  private static void refused(ThrowingCallable call, AttestationExceptionStatus status) {
    assertThatThrownBy(call)
        .isInstanceOf(GeneralException.class)
        .extracting(e -> ((GeneralException) e).getStatus())
        .isEqualTo(status);
  }

  private static String googleUrl() {
    return "http://localhost:" + google.getAddress().getPort() + "/attestation/status";
  }

  private static KeyPair newPair() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    return generator.generateKeyPair();
  }
}
