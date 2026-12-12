package io.github.org4j.attestation.property;

import io.github.org4j.attestation.constant.AttestationConstants;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import java.time.Duration;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * What a phone key's attestation must lead to. Each platform is checked once its section is set.
 *
 * @param maxAge how old an attestation may be, either way, by the phone's clock on Android and by
 *     Apple's certificate on iOS
 * @param android Android key attestation
 * @param apple Apple App Attest
 */
@Validated
@ConfigurationProperties(AttestationConstants.PROPERTIES_PREFIX)
public record AttestationProperties(
    @DefaultValue("5m") Duration maxAge,
    @Nullable @Valid Android android,
    @Nullable @Valid Apple apple) {

  /**
   * The app and the phones Android attestations are accepted from.
   *
   * @param roots Google's hardware attestation roots, PEM
   * @param packageName the app's package name, as Android attests it
   * @param signers SHA-256 fingerprints of the app's signing certificates, as Play Console shows
   *     them: {@code AB:CD:...}
   * @param minAppVersion the oldest app version code accepted; 0 accepts any
   * @param minOsVersion the oldest Android major version accepted, such as 14; 0 accepts any
   * @param minPatchLevel the oldest security patch accepted, as yyyyMM; 0 accepts any
   * @param revocationUrl Google's list of revoked attestation certificates
   * @param playIntegrity Play Integrity, which checks the app's own tokens once it is set
   */
  public record Android(
      @NotBlank String roots,
      @NotBlank String packageName,
      @NotEmpty List<String> signers,
      @DefaultValue("0") long minAppVersion,
      @DefaultValue("0") int minOsVersion,
      @DefaultValue("0") int minPatchLevel,
      @NotBlank @DefaultValue("https://android.googleapis.com/attestation/status")
          String revocationUrl,
      @Nullable @Valid PlayIntegrity playIntegrity) {}

  /**
   * Where the app's Play Integrity tokens are decoded.
   *
   * @param credentials the key of a Google Cloud service account allowed to call the Play Integrity
   *     API, as Google gives it: JSON
   * @param url Play Integrity's API; Google's own address by default
   */
  public record PlayIntegrity(
      @NotBlank String credentials,
      @NotBlank @DefaultValue("https://playintegrity.googleapis.com") String url) {}

  /**
   * The app and the phones App Attest attestations are accepted from.
   *
   * @param root Apple's App Attestation root, PEM
   * @param appId the app's App ID, team ID and bundle ID: {@code ABCDE12345.uz.bank.app}
   * @param minOsVersion the oldest iOS version accepted, such as 17.0; empty accepts any
   * @param development whether App Attest's development environment is accepted; never in
   *     production
   */
  public record Apple(
      @NotBlank String root,
      @NotBlank String appId,
      @DefaultValue("") @Pattern(regexp = "|\\d+(\\.\\d+)*") String minOsVersion,
      @DefaultValue("false") boolean development) {}
}
