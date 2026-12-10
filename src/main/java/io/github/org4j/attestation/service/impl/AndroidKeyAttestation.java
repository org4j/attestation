package io.github.org4j.attestation.service.impl;

import io.github.org4j.attestation.constant.AttestationConstants;
import io.github.org4j.attestation.enums.AttestationExceptionStatus;
import io.github.org4j.attestation.enums.Platform;
import io.github.org4j.attestation.property.AttestationProperties;
import io.github.org4j.attestation.service.KeyAttestation;
import io.github.org4j.error.exception.GeneralException;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;

public class AndroidKeyAttestation implements KeyAttestation {

  private final Set<TrustAnchor> roots;
  private final Set<String> signers;
  private final Supplier<Set<String>> revoked;
  private final AttestationProperties.Android settings;
  private final Duration maxAge;

  public AndroidKeyAttestation(
      Set<TrustAnchor> roots,
      Set<String> signers,
      Supplier<Set<String>> revoked,
      AttestationProperties.Android settings,
      Duration maxAge) {
    this.roots = roots;
    this.signers = signers;
    this.revoked = revoked;
    this.settings = settings;
    this.maxAge = maxAge;
  }

  @Override
  public Platform platform() {
    return Platform.ANDROID;
  }

  @Override
  public void verify(PublicKey key, String attestation, byte[] challenge) {
    try {
      check(key, attestation, challenge);
    } catch (GeneralSecurityException
        | IllegalArgumentException
        | IndexOutOfBoundsException
        | ArithmeticException
        | ClassCastException e) {
      throw new GeneralException(AttestationExceptionStatus.ATTESTATION_REFUSED, e);
    }
  }

  private void check(PublicKey key, String attestation, byte[] challenge)
      throws GeneralSecurityException {
    List<X509Certificate> chain = chain(attestation);
    Set<String> revokedSerials = revoked.get();
    require(
        chain.stream()
            .noneMatch(cert -> revokedSerials.contains(cert.getSerialNumber().toString(16))));
    X509Certificate leaf = chain.getFirst();
    require(Arrays.equals(leaf.getPublicKey().getEncoded(), key.getEncoded()));
    ASN1Sequence description = keyDescription(leaf);
    require(enumerated(description, AttestationConstants.ANDROID_SECURITY_LEVEL) != 0);
    require(
        MessageDigest.isEqual(
            octets(description, AttestationConstants.ANDROID_CHALLENGE), challenge));
    ASN1Sequence hardware = sequence(description, AttestationConstants.ANDROID_HARDWARE_ENFORCED);
    ASN1Sequence software = sequence(description, AttestationConstants.ANDROID_SOFTWARE_ENFORCED);
    ASN1Sequence rootOfTrust =
        ASN1Sequence.getInstance(tagged(AttestationConstants.ANDROID_ROOT_OF_TRUST, hardware));
    require(
        ASN1Boolean.getInstance(rootOfTrust.getObjectAt(AttestationConstants.ANDROID_DEVICE_LOCKED))
            .isTrue());
    require(enumerated(rootOfTrust, AttestationConstants.ANDROID_VERIFIED_BOOT_STATE) == 0);
    Instant created =
        Instant.ofEpochMilli(
            integer(tagged(AttestationConstants.ANDROID_CREATION_TIME, software, hardware)));
    require(Duration.between(created, Instant.now()).abs().compareTo(maxAge) <= 0);
    ASN1Sequence application =
        ASN1Sequence.getInstance(
            ASN1OctetString.getInstance(
                    tagged(AttestationConstants.ANDROID_APPLICATION_ID, software, hardware))
                .getOctets());
    Long version = packages(application).get(settings.packageName());
    require(version != null && version >= settings.minAppVersion());
    require(!Collections.disjoint(digests(application), signers));
    if (settings.minOsVersion() > 0) {
      require(
          integer(tagged(AttestationConstants.ANDROID_OS_VERSION, hardware))
                  / AttestationConstants.ANDROID_OS_MAJOR
              >= settings.minOsVersion());
    }
    if (settings.minPatchLevel() > 0) {
      require(
          integer(tagged(AttestationConstants.ANDROID_PATCH_LEVEL, hardware))
              >= settings.minPatchLevel());
    }
  }

  private List<X509Certificate> chain(String attestation) throws GeneralSecurityException {
    CertificateFactory factory = CertificateFactory.getInstance("X.509");
    List<X509Certificate> chain = new ArrayList<>();
    for (String part : attestation.split("\\.", -1)) {
      chain.add(
          (X509Certificate)
              factory.generateCertificate(
                  new ByteArrayInputStream(Base64.getDecoder().decode(part))));
    }
    List<X509Certificate> path =
        chain.stream()
            .filter(cert -> roots.stream().noneMatch(root -> root.getTrustedCert().equals(cert)))
            .toList();
    PKIXParameters parameters = new PKIXParameters(roots);
    parameters.setRevocationEnabled(false);
    CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(path), parameters);
    return chain;
  }

  private static ASN1Sequence keyDescription(X509Certificate leaf) {
    byte[] value = leaf.getExtensionValue(AttestationConstants.ANDROID_KEY_DESCRIPTION);
    require(value != null);
    return ASN1Sequence.getInstance(ASN1OctetString.getInstance(value).getOctets());
  }

  // The first list that carries the tag wins: an app's ID may sit in either authorization list.
  private static ASN1Encodable tagged(int tag, ASN1Sequence... lists) {
    for (ASN1Sequence list : lists) {
      for (ASN1Encodable element : list) {
        if (element instanceof ASN1TaggedObject tagged && tagged.getTagNo() == tag) {
          return tagged.getExplicitBaseObject();
        }
      }
    }
    throw refused();
  }

  private static Map<String, Long> packages(ASN1Sequence application) {
    Map<String, Long> versions = new HashMap<>();
    for (ASN1Encodable info : ASN1Set.getInstance(application.getObjectAt(0))) {
      ASN1Sequence fields = ASN1Sequence.getInstance(info);
      versions.put(
          new String(octets(fields, 0), StandardCharsets.UTF_8), integer(fields.getObjectAt(1)));
    }
    return versions;
  }

  private static List<String> digests(ASN1Sequence application) {
    List<String> digests = new ArrayList<>();
    for (ASN1Encodable digest :
        ASN1Set.getInstance(
            application.getObjectAt(AttestationConstants.ANDROID_SIGNATURE_DIGESTS))) {
      digests.add(HexFormat.of().formatHex(ASN1OctetString.getInstance(digest).getOctets()));
    }
    return digests;
  }

  private static ASN1Sequence sequence(ASN1Sequence sequence, int index) {
    return ASN1Sequence.getInstance(sequence.getObjectAt(index));
  }

  private static int enumerated(ASN1Sequence sequence, int index) {
    return ASN1Enumerated.getInstance(sequence.getObjectAt(index)).intValueExact();
  }

  private static long integer(ASN1Encodable value) {
    return ASN1Integer.getInstance(value).longValueExact();
  }

  private static byte[] octets(ASN1Sequence sequence, int index) {
    return ASN1OctetString.getInstance(sequence.getObjectAt(index)).getOctets();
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
