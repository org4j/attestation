package io.github.org4j.attestation.service.impl;

import com.webauthn4j.util.MessageDigestUtil;
import io.github.org4j.attestation.client.GooglePlayIntegrityClient;
import io.github.org4j.attestation.constant.AttestationConstants;
import io.github.org4j.attestation.enums.AttestationExceptionStatus;
import io.github.org4j.attestation.enums.Platform;
import io.github.org4j.attestation.model.PlayIntegrityVerdict;
import io.github.org4j.attestation.property.AttestationProperties;
import io.github.org4j.attestation.service.AppAttestation;
import io.github.org4j.error.exception.GeneralException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

// The app passes Play Integrity the request's SHA-256 as base64url, without padding.
public class PlayIntegrityAppAttestation implements AppAttestation {

  private final GooglePlayIntegrityClient google;
  private final Set<String> signers;
  private final AttestationProperties.Android settings;
  private final Duration maxAge;

  public PlayIntegrityAppAttestation(
      GooglePlayIntegrityClient google,
      Set<String> signers,
      AttestationProperties.Android settings,
      Duration maxAge) {
    this.google = google;
    this.signers = signers;
    this.settings = settings;
    this.maxAge = maxAge;
  }

  @Override
  public Platform platform() {
    return Platform.ANDROID;
  }

  @Override
  public void verify(String token, String request) {
    PlayIntegrityVerdict.Payload payload = google.decode(token);
    try {
      check(
          payload,
          MessageDigestUtil.createSHA256().digest(request.getBytes(StandardCharsets.UTF_8)));
    } catch (IllegalArgumentException e) {
      throw new GeneralException(AttestationExceptionStatus.ATTESTATION_REFUSED, e);
    }
  }

  private void check(PlayIntegrityVerdict.Payload payload, byte[] requestHash) {
    PlayIntegrityVerdict.RequestDetails request = present(payload.requestDetails());
    require(settings.packageName().equals(request.requestPackageName()));
    require(
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(requestHash)
            .equals(request.requestHash()));
    Instant issued = Instant.ofEpochMilli(Long.parseLong(present(request.timestampMillis())));
    require(Duration.between(issued, Instant.now()).abs().compareTo(maxAge) <= 0);
    PlayIntegrityVerdict.AppIntegrity app = present(payload.appIntegrity());
    require(AttestationConstants.PLAY_RECOGNIZED.equals(app.appRecognitionVerdict()));
    require(settings.packageName().equals(app.packageName()));
    require(!Collections.disjoint(present(app.certificateSha256Digest()), signers));
    require(Long.parseLong(present(app.versionCode())) >= settings.minAppVersion());
    List<String> device = present(present(payload.deviceIntegrity()).deviceRecognitionVerdict());
    require(device.contains(AttestationConstants.MEETS_DEVICE_INTEGRITY));
  }

  private static <T> T present(@Nullable T value) {
    if (value == null) {
      throw refused();
    }
    return value;
  }

  private static void require(boolean condition) {
    if (!condition) {
      throw refused();
    }
  }

  private static GeneralException refused() {
    return new GeneralException(AttestationExceptionStatus.ATTESTATION_REFUSED);
  }
}
