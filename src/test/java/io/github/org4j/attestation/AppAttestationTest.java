package io.github.org4j.attestation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.org4j.attestation.TestPlayIntegrity.Verdict;
import io.github.org4j.attestation.config.AttestationAutoConfiguration;
import io.github.org4j.attestation.enums.AttestationExceptionStatus;
import io.github.org4j.attestation.enums.Platform;
import io.github.org4j.attestation.service.AppAttestation;
import io.github.org4j.attestation.service.AppAttestations;
import io.github.org4j.attestation.service.impl.AppleAppAttestation;
import io.github.org4j.attestation.service.impl.PlayIntegrityAppAttestation;
import io.github.org4j.error.exception.GeneralException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class AppAttestationTest {

  private static final String REQUEST = "thumbprint.request";

  private final ApplicationContextRunner app =
      new ApplicationContextRunner()
          .withConfiguration(AutoConfigurations.of(AttestationAutoConfiguration.class))
          .withPropertyValues(
              "org4j.attestation.android.roots=" + TestAttestations.androidRoots(),
              "org4j.attestation.android.package-name=" + TestAttestations.PACKAGE,
              "org4j.attestation.android.signers=AB" + ":AB".repeat(31),
              "org4j.attestation.android.min-app-version=2",
              "org4j.attestation.android.play-integrity.credentials="
                  + TestPlayIntegrity.credentials(),
              "org4j.attestation.android.play-integrity.url=" + TestPlayIntegrity.url(),
              "org4j.attestation.apple.root=" + TestAttestations.appleRoot(),
              "org4j.attestation.apple.app-id=" + TestAttestations.APP_ID);

  @Test
  void aPlayIntegrityTokenOfTheAppOnAGenuinePhoneIsAccepted() {
    String token = TestPlayIntegrity.token(REQUEST);

    app.run(
        context ->
            assertThatCode(
                    () -> context.getBean(PlayIntegrityAppAttestation.class).verify(token, REQUEST))
                .doesNotThrowAnyException());
  }

  @Test
  void aPlayIntegrityTokenOffInAnyWayIsRefused() {
    Instant now = Instant.now();
    String[] refused = {
      TestPlayIntegrity.token("thumbprint.other"),
      TestPlayIntegrity.token(REQUEST, Verdict.app().packageName("com.other.app")),
      TestPlayIntegrity.token(REQUEST, Verdict.app().unrecognized()),
      TestPlayIntegrity.token(REQUEST, Verdict.app().signer(new byte[] {1})),
      TestPlayIntegrity.token(REQUEST, Verdict.app().appVersion(1)),
      TestPlayIntegrity.token(REQUEST, Verdict.app().unlocked()),
      TestPlayIntegrity.token(REQUEST, Verdict.app().issued(now.minus(1, ChronoUnit.HOURS))),
      "forged"
    };

    app.run(
        context -> {
          AppAttestation google = context.getBean(PlayIntegrityAppAttestation.class);
          for (String token : refused) {
            refused(
                () -> google.verify(token, REQUEST),
                AttestationExceptionStatus.ATTESTATION_REFUSED);
          }
        });
  }

  @Test
  void withoutGooglePlayIntegrityTokensWait() {
    String token = TestPlayIntegrity.token(REQUEST);

    app.withPropertyValues("org4j.attestation.android.play-integrity.url=http://localhost:1")
        .run(
            context ->
                refused(
                    () -> context.getBean(PlayIntegrityAppAttestation.class).verify(token, REQUEST),
                    AttestationExceptionStatus.ATTESTATION_UNAVAILABLE));
  }

  @Test
  void anAppAttestObjectMadeForTheRequestIsAccepted() throws Exception {
    String attestation = TestAttestations.apple(REQUEST);

    app.run(
        context ->
            assertThatCode(
                    () ->
                        context
                            .getBean(AppAttestations.class)
                            .find(Platform.IOS)
                            .orElseThrow()
                            .verify(attestation, REQUEST))
                .doesNotThrowAnyException());
  }

  @Test
  void anAppAttestObjectMadeForAnotherRequestIsRefused() throws Exception {
    String attestation = TestAttestations.apple("thumbprint.other");

    app.run(
        context ->
            refused(
                () -> context.getBean(AppleAppAttestation.class).verify(attestation, REQUEST),
                AttestationExceptionStatus.ATTESTATION_REFUSED));
  }

  @Test
  void eachPlatformFindsItsOwnAppVerifier() {
    app.run(
        context -> {
          AppAttestations attestations = context.getBean(AppAttestations.class);
          assertThat(attestations.find(Platform.ANDROID))
              .containsSame(context.getBean(PlayIntegrityAppAttestation.class));
          assertThat(attestations.find(Platform.IOS))
              .containsSame(context.getBean(AppleAppAttestation.class));
        });
  }

  @Test
  void withoutPlayIntegritysSettingsAndroidHasNoAppVerifier() {
    new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(AttestationAutoConfiguration.class))
        .withPropertyValues(
            "org4j.attestation.android.roots=" + TestAttestations.androidRoots(),
            "org4j.attestation.android.package-name=" + TestAttestations.PACKAGE,
            "org4j.attestation.android.signers=AB" + ":AB".repeat(31))
        .run(
            context -> {
              assertThat(context).doesNotHaveBean(PlayIntegrityAppAttestation.class);
              assertThat(context.getBean(AppAttestations.class).find(Platform.ANDROID)).isEmpty();
            });
  }

  private static void refused(ThrowingCallable call, AttestationExceptionStatus status) {
    assertThatThrownBy(call)
        .isInstanceOf(GeneralException.class)
        .extracting(e -> ((GeneralException) e).getStatus())
        .isEqualTo(status);
  }
}
