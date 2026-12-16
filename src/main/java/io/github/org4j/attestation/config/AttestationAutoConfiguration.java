package io.github.org4j.attestation.config;

import com.google.auth.oauth2.ServiceAccountCredentials;
import com.webauthn4j.anchor.TrustAnchorRepository;
import com.webauthn4j.appattest.DeviceCheckManager;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.verifier.attestation.trustworthiness.certpath.DefaultCertPathTrustworthinessVerifier;
import io.github.org4j.attestation.client.GoogleAttestationClient;
import io.github.org4j.attestation.client.GooglePlayIntegrityClient;
import io.github.org4j.attestation.constant.AttestationConstants;
import io.github.org4j.attestation.property.AttestationProperties;
import io.github.org4j.attestation.service.AppAttestation;
import io.github.org4j.attestation.service.AppAttestations;
import io.github.org4j.attestation.service.KeyAttestation;
import io.github.org4j.attestation.service.KeyAttestations;
import io.github.org4j.attestation.service.impl.AndroidKeyAttestation;
import io.github.org4j.attestation.service.impl.AppleAppAttestation;
import io.github.org4j.attestation.service.impl.PlayIntegrityAppAttestation;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.cert.TrustAnchor;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.pem.PemContent;
import org.springframework.context.annotation.Bean;
import org.springframework.web.client.RestClient;

/**
 * {@link AndroidKeyAttestation} once {@code org4j.attestation.android.package-name} is set, {@link
 * PlayIntegrityAppAttestation} once {@code org4j.attestation.android.play-integrity.credentials}
 * is, and {@link AppleAppAttestation} once {@code org4j.attestation.apple.app-id} is; {@link
 * KeyAttestations} and {@link AppAttestations} find the one for a platform.
 */
@AutoConfiguration
@EnableConfigurationProperties(AttestationProperties.class)
public class AttestationAutoConfiguration {

  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnProperty(prefix = AttestationConstants.ANDROID_PREFIX, name = "package-name")
  GoogleAttestationClient googleAttestationClient(
      AttestationProperties properties, ObjectProvider<RestClient.Builder> builders) {
    return new GoogleAttestationClient(
        builders
            .getIfAvailable(RestClient::builder)
            .baseUrl(android(properties).revocationUrl())
            .build());
  }

  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnProperty(prefix = AttestationConstants.ANDROID_PREFIX, name = "package-name")
  AndroidKeyAttestation androidKeyAttestation(
      AttestationProperties properties, GoogleAttestationClient google) {
    AttestationProperties.Android android = android(properties);
    return new AndroidKeyAttestation(
        anchors(android.roots()),
        signers(android).map(HexFormat.of()::formatHex).collect(Collectors.toUnmodifiableSet()),
        google::findRevokedSerials,
        android,
        properties.maxAge());
  }

  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnProperty(prefix = AttestationConstants.APPLE_PREFIX, name = "app-id")
  AppleAppAttestation appleAppAttestation(AttestationProperties properties) {
    AttestationProperties.Apple apple = Objects.requireNonNull(properties.apple());
    Set<TrustAnchor> roots = anchors(apple.root());
    return new AppleAppAttestation(
        manager(roots, true),
        apple.development() ? manager(roots, false) : null,
        apple.appId(),
        apple.minOsVersion(),
        properties.maxAge());
  }

  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnProperty(prefix = AttestationConstants.PLAY_INTEGRITY_PREFIX, name = "credentials")
  GooglePlayIntegrityClient googlePlayIntegrityClient(
      AttestationProperties properties, ObjectProvider<RestClient.Builder> builders) {
    AttestationProperties.Android android = android(properties);
    AttestationProperties.PlayIntegrity playIntegrity =
        Objects.requireNonNull(android.playIntegrity());
    return new GooglePlayIntegrityClient(
        builders.getIfAvailable(RestClient::builder).baseUrl(playIntegrity.url()).build(),
        credentials(playIntegrity.credentials()),
        android.packageName());
  }

  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnProperty(prefix = AttestationConstants.PLAY_INTEGRITY_PREFIX, name = "credentials")
  PlayIntegrityAppAttestation playIntegrityAppAttestation(
      AttestationProperties properties, GooglePlayIntegrityClient google) {
    AttestationProperties.Android android = android(properties);
    return new PlayIntegrityAppAttestation(
        google,
        signers(android)
            .map(Base64.getUrlEncoder().withoutPadding()::encodeToString)
            .collect(Collectors.toUnmodifiableSet()),
        android,
        properties.maxAge());
  }

  @Bean
  @ConditionalOnMissingBean
  AppAttestations appAttestations(ObjectProvider<AppAttestation> verifiers) {
    return new AppAttestations(verifiers.orderedStream().toList());
  }

  @Bean
  @ConditionalOnMissingBean
  KeyAttestations keyAttestations(ObjectProvider<KeyAttestation> verifiers) {
    return new KeyAttestations(verifiers.orderedStream().toList());
  }

  private static AttestationProperties.Android android(AttestationProperties properties) {
    return Objects.requireNonNull(properties.android());
  }

  private static Stream<byte[]> signers(AttestationProperties.Android android) {
    return android.signers().stream()
        .map(fingerprint -> HexFormat.of().parseHex(fingerprint.replace(":", "")));
  }

  private static ServiceAccountCredentials credentials(String json) {
    try {
      return (ServiceAccountCredentials)
          ServiceAccountCredentials.fromStream(
                  new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)))
              .createScoped(AttestationConstants.PLAY_INTEGRITY_SCOPE);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static DeviceCheckManager manager(Set<TrustAnchor> roots, boolean production) {
    DeviceCheckManager manager =
        new DeviceCheckManager(
            new DefaultCertPathTrustworthinessVerifier(
                new TrustAnchorRepository() {
                  @Override
                  public Set<TrustAnchor> find(AAGUID aaguid) {
                    return roots;
                  }

                  @Override
                  public Set<TrustAnchor> find(byte[] attestationCertificateKeyIdentifier) {
                    return roots;
                  }
                }));
    manager.getAttestationDataValidator().setProduction(production);
    return manager;
  }

  private static Set<TrustAnchor> anchors(String pem) {
    return PemContent.of(pem).getCertificates().stream()
        .map(certificate -> new TrustAnchor(certificate, null))
        .collect(Collectors.toUnmodifiableSet());
  }
}
