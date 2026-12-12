package io.github.org4j.attestation.service.impl;

import com.webauthn4j.appattest.DeviceCheckManager;
import com.webauthn4j.appattest.data.DCAttestationData;
import com.webauthn4j.appattest.data.DCAttestationParameters;
import com.webauthn4j.appattest.data.DCAttestationRequest;
import com.webauthn4j.appattest.data.attestation.statement.AppleAppAttestAttestationStatement;
import com.webauthn4j.appattest.server.DCServerProperty;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.util.MessageDigestUtil;
import com.webauthn4j.util.exception.WebAuthnException;
import com.webauthn4j.verifier.exception.BadAaguidException;
import io.github.org4j.attestation.constant.AttestationConstants;
import io.github.org4j.attestation.enums.AttestationExceptionStatus;
import io.github.org4j.attestation.enums.Platform;
import io.github.org4j.attestation.service.AppAttestation;
import io.github.org4j.attestation.service.KeyAttestation;
import io.github.org4j.error.exception.GeneralException;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.jspecify.annotations.Nullable;

public class AppleAppAttestation implements KeyAttestation, AppAttestation {

  private final DeviceCheckManager production;
  private final @Nullable DeviceCheckManager development;
  private final String appId;
  private final String minOsVersion;
  private final Duration maxAge;

  public AppleAppAttestation(
      DeviceCheckManager production,
      @Nullable DeviceCheckManager development,
      String appId,
      String minOsVersion,
      Duration maxAge) {
    this.production = production;
    this.development = development;
    this.appId = appId;
    this.minOsVersion = minOsVersion;
    this.maxAge = maxAge;
  }

  @Override
  public Platform platform() {
    return Platform.IOS;
  }

  // App Attest binds the key through the client data hash, so the key itself isn't compared.
  @Override
  public void verify(PublicKey key, String attestation, byte[] clientDataHash) {
    verify(attestation, clientDataHash);
  }

  // A fresh App Attest object proves the app as well: its key is made for this one request.
  @Override
  public void verify(String attestation, String request) {
    verify(
        attestation,
        MessageDigestUtil.createSHA256().digest(request.getBytes(StandardCharsets.UTF_8)));
  }

  private void verify(String attestation, byte[] clientDataHash) {
    try {
      check(attestation, clientDataHash);
    } catch (WebAuthnException | IllegalArgumentException e) {
      throw new GeneralException(AttestationExceptionStatus.ATTESTATION_REFUSED, e);
    }
  }

  private void check(String attestation, byte[] clientDataHash) {
    byte[] attestationObject = Base64.getDecoder().decode(attestation);
    DCAttestationData parsed =
        production.parse(new DCAttestationRequest(new byte[0], attestationObject, clientDataHash));
    AttestationObject object = parsed.getAttestationObject();
    if (object == null) {
      throw refused();
    }
    // The app sends no key ID: the attested credential's ID is checked against the attested key.
    byte[] keyId =
        Optional.ofNullable(object.getAuthenticatorData().getAttestedCredentialData())
            .map(AttestedCredentialData::getCredentialId)
            .orElseThrow(AppleAppAttestation::refused);
    DCAttestationRequest request =
        new DCAttestationRequest(keyId, attestationObject, clientDataHash);
    DCAttestationParameters parameters =
        new DCAttestationParameters(new DCServerProperty(appId, clientDataHash));
    try {
      production.validate(request, parameters);
    } catch (BadAaguidException e) {
      if (development == null) {
        throw e;
      }
      development.validate(request, parameters);
    }
    X509Certificate leaf =
        ((AppleAppAttestAttestationStatement) object.getAttestationStatement())
            .getX5c()
            .getEndEntityAttestationCertificate()
            .getCertificate();
    if (Duration.between(leaf.getNotBefore().toInstant(), Instant.now()).abs().compareTo(maxAge)
        > 0) {
      throw refused();
    }
    if (!minOsVersion.isEmpty() && compare(osVersion(leaf), minOsVersion) < 0) {
      throw refused();
    }
  }

  private static String osVersion(X509Certificate leaf) {
    byte[] value = leaf.getExtensionValue(AttestationConstants.APPLE_OS_VERSION_EXTENSION);
    if (value == null) {
      throw refused();
    }
    for (ASN1Encodable element :
        ASN1Sequence.getInstance(ASN1OctetString.getInstance(value).getOctets())) {
      if (element instanceof ASN1TaggedObject tagged
          && tagged.getTagNo() == AttestationConstants.APPLE_OS_VERSION) {
        return new String(
            ASN1OctetString.getInstance(tagged.getBaseObject()).getOctets(),
            StandardCharsets.UTF_8);
      }
    }
    throw refused();
  }

  private static int compare(String version, String other) {
    String[] parts = version.split("\\.", -1);
    String[] otherParts = other.split("\\.", -1);
    for (int i = 0; i < Math.max(parts.length, otherParts.length); i++) {
      int difference =
          Integer.compare(
              i < parts.length ? Integer.parseInt(parts[i]) : 0,
              i < otherParts.length ? Integer.parseInt(otherParts[i]) : 0);
      if (difference != 0) {
        return difference;
      }
    }
    return 0;
  }

  private static GeneralException refused() {
    return new GeneralException(AttestationExceptionStatus.ATTESTATION_REFUSED);
  }
}
