package io.github.org4j.attestation;

import com.webauthn4j.appattest.DeviceCheckManager;
import com.webauthn4j.appattest.data.attestation.statement.AppleAppAttestAttestationStatement;
import com.webauthn4j.converter.AttestationObjectConverter;
import com.webauthn4j.converter.AuthenticatorDataConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey;
import com.webauthn4j.data.attestation.statement.AttestationCertificatePath;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/**
 * Attestations as Android and App Attest give them, issued by this class's own roots: an app's
 * tests set those roots, {@link #PACKAGE}, {@link #SIGNER} and {@link #APP_ID} and send these.
 */
public final class TestAttestations {

  public static final String PACKAGE = "org4j.test.app";
  public static final String APP_ID = "TEAMID1234.org4j.test.app";
  public static final byte[] SIGNER = HexFormat.of().parseHex("AB".repeat(32));
  private static final String PASS = "changeit";
  private static final Path DIR = directory();
  private static final String ANDROID_ROOT = root("android");
  private static final String REVOKED_ROOT = root("revoked");
  private static final String APPLE_ROOT = root("apple");

  public record Attested(KeyPair device, String publicKey, String attestation) {}

  /** What an Android key's attestation says about the phone and the app holding the key. */
  public record Android(
      boolean locked,
      String packageName,
      byte[] signer,
      long appVersion,
      int osVersion,
      int patchLevel,
      Instant created,
      String root) {

    public static Android app() {
      return new Android(true, PACKAGE, SIGNER, 2, 160_000, 202_606, Instant.now(), ANDROID_ROOT);
    }

    public Android unlocked() {
      return new Android(
          false, packageName, signer, appVersion, osVersion, patchLevel, created, root);
    }

    public Android packageName(String name) {
      return new Android(locked, name, signer, appVersion, osVersion, patchLevel, created, root);
    }

    public Android signer(byte[] digest) {
      return new Android(
          locked, packageName, digest, appVersion, osVersion, patchLevel, created, root);
    }

    public Android appVersion(long version) {
      return new Android(
          locked, packageName, signer, version, osVersion, patchLevel, created, root);
    }

    public Android osVersion(int version) {
      return new Android(
          locked, packageName, signer, appVersion, version, patchLevel, created, root);
    }

    public Android revokedRoot() {
      return new Android(
          locked, packageName, signer, appVersion, osVersion, patchLevel, created, REVOKED_ROOT);
    }

    public Android created(Instant at) {
      return new Android(locked, packageName, signer, appVersion, osVersion, patchLevel, at, root);
    }

    public Android patchLevel(int level) {
      return new Android(locked, packageName, signer, appVersion, osVersion, level, created, root);
    }
  }

  public static String androidRoots() {
    return pem("android") + pem("revoked");
  }

  /** Google's revocation list, as it answers, with the revoked root in it. */
  public static String revocationList() {
    try {
      return "{\"entries\":{\"%s\":{\"status\":\"REVOKED\",\"reason\":\"KEY_COMPROMISE\"}}}"
          .formatted(rootCertificate(REVOKED_ROOT).getSerialNumber().toString(16));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  public static String appleRoot() {
    return pem("apple");
  }

  /** An attestation of {@link Android#app()} whose challenge the device's key gives. */
  public static Attested android(Function<PublicKey, byte[]> challenge) throws Exception {
    return android(challenge, Android.app());
  }

  public static Attested android(Function<PublicKey, byte[]> challenge, Android claims)
      throws Exception {
    String alias = "device" + System.nanoTime();
    keytool(
        "-genkeypair",
        "-alias",
        alias,
        "-keyalg",
        "EC",
        "-groupname",
        "secp256r1",
        "-dname",
        "CN=Android Keystore Key",
        "-keystore",
        store(alias),
        "-storepass",
        PASS,
        "-storetype",
        "pkcs12");
    KeyPair pair = pair(alias);
    DERSequence applicationId =
        new DERSequence(
            new ASN1Encodable[] {
              new DERSet(
                  new DERSequence(
                      new ASN1Encodable[] {
                        new DEROctetString(utf8(claims.packageName())),
                        new ASN1Integer(claims.appVersion())
                      })),
              new DERSet(new DEROctetString(claims.signer()))
            });
    DERSequence rootOfTrust =
        new DERSequence(
            new ASN1Encodable[] {
              new DEROctetString(new byte[32]),
              ASN1Boolean.getInstance(claims.locked()),
              new ASN1Enumerated(0),
              new DEROctetString(new byte[32])
            });
    byte[] description =
        new DERSequence(
                new ASN1Encodable[] {
                  new ASN1Integer(300),
                  new ASN1Enumerated(1),
                  new ASN1Integer(300),
                  new ASN1Enumerated(1),
                  new DEROctetString(challenge.apply(pair.getPublic())),
                  new DEROctetString(new byte[0]),
                  new DERSequence(
                      new ASN1Encodable[] {
                        new DERTaggedObject(
                            true, 701, new ASN1Integer(claims.created().toEpochMilli())),
                        new DERTaggedObject(
                            true, 709, new DEROctetString(applicationId.getEncoded()))
                      }),
                  new DERSequence(
                      new ASN1Encodable[] {
                        new DERTaggedObject(true, 704, rootOfTrust),
                        new DERTaggedObject(true, 705, new ASN1Integer(claims.osVersion())),
                        new DERTaggedObject(true, 706, new ASN1Integer(claims.patchLevel()))
                      })
                })
            .getEncoded();
    X509Certificate leaf =
        issue(claims.root(), alias, "-1M", Map.of("1.3.6.1.4.1.11129.2.1.17", description));
    String chain =
        Base64.getEncoder().encodeToString(leaf.getEncoded())
            + "."
            + Base64.getEncoder().encodeToString(rootCertificate(claims.root()).getEncoded());
    return new Attested(
        pair, Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()), chain);
  }

  /** A new App Attest object made for the request's text: the app's own token for one request. */
  public static String apple(String request) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    return apple(generator.generateKeyPair(), key -> requestHash(request)).attestation();
  }

  private static byte[] requestHash(String request) {
    try {
      return sha256(utf8(request));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /** App Attest's object for {@link #APP_ID} on iOS 26, binding the device's key by a challenge. */
  public static Attested apple(KeyPair device, Function<PublicKey, byte[]> challenge)
      throws Exception {
    return apple(device, challenge, "-1M", "26.0");
  }

  /**
   * As {@link #apple(KeyPair, Function)}, issued at a keytool date to a phone on an iOS version.
   */
  public static Attested apple(
      KeyPair device, Function<PublicKey, byte[]> challenge, String issued, String iosVersion)
      throws Exception {
    String alias = "credential" + System.nanoTime();
    keytool(
        "-genkeypair",
        "-alias",
        alias,
        "-keyalg",
        "EC",
        "-groupname",
        "secp256r1",
        "-dname",
        "CN=App Attest Key",
        "-keystore",
        store(alias),
        "-storepass",
        PASS,
        "-storetype",
        "pkcs12");
    ECPublicKey credential = (ECPublicKey) pair(alias).getPublic();
    byte[] point =
        SubjectPublicKeyInfo.getInstance(credential.getEncoded()).getPublicKeyData().getBytes();
    AuthenticatorData<RegistrationExtensionAuthenticatorOutput> authData =
        new AuthenticatorData<>(
            sha256(utf8(APP_ID)),
            AuthenticatorData.BIT_AT,
            0,
            new AttestedCredentialData(
                new AAGUID(Arrays.copyOf("appattest".getBytes(StandardCharsets.US_ASCII), 16)),
                sha256(point),
                EC2COSEKey.create(credential, COSEAlgorithmIdentifier.ES256)));
    ObjectConverter converter = DeviceCheckManager.createObjectConverter();
    byte[] nonce =
        sha256(
            new AuthenticatorDataConverter(converter).convert(authData),
            challenge.apply(device.getPublic()));
    X509Certificate leaf =
        issue(
            APPLE_ROOT,
            alias,
            issued,
            Map.of(
                "1.2.840.113635.100.8.2",
                new DERSequence(new DERTaggedObject(true, 1, new DEROctetString(nonce)))
                    .getEncoded(),
                "1.2.840.113635.100.8.7",
                new DERSequence(
                        new DERTaggedObject(true, 1400, new DEROctetString(utf8(iosVersion))))
                    .getEncoded()));
    AttestationObject object =
        new AttestationObject(
            authData,
            new AppleAppAttestAttestationStatement(
                new AttestationCertificatePath(List.of(leaf)), new byte[] {1}));
    return new Attested(
        device,
        Base64.getEncoder().encodeToString(device.getPublic().getEncoded()),
        Base64.getEncoder()
            .encodeToString(new AttestationObjectConverter(converter).convertToBytes(object)));
  }

  private static X509Certificate issue(
      String root, String alias, String issued, Map<String, byte[]> extensions) throws Exception {
    String csr = DIR.resolve(alias + ".csr").toString();
    String cer = DIR.resolve(alias + ".cer").toString();
    keytool(
        "-certreq", "-alias", alias, "-keystore", store(alias), "-storepass", PASS, "-file", csr);
    List<String> args =
        new ArrayList<>(
            List.of(
                "-gencert",
                "-alias",
                root,
                "-keystore",
                store(root),
                "-storepass",
                PASS,
                "-infile",
                csr,
                "-outfile",
                cer,
                "-startdate",
                issued,
                "-validity",
                "30"));
    extensions.forEach(
        (oid, extension) ->
            args.addAll(List.of("-ext", oid + "=" + HexFormat.of().formatHex(extension))));
    keytool(args.toArray(String[]::new));
    try (FileInputStream in = new FileInputStream(cer)) {
      return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
    }
  }

  private static String root(String name) {
    String alias = name + "root";
    keytool(
        "-genkeypair",
        "-alias",
        alias,
        "-keyalg",
        "EC",
        "-groupname",
        "secp256r1",
        "-dname",
        "CN=Test " + name + " attestation root",
        "-ext",
        "bc:c",
        "-validity",
        "3650",
        "-keystore",
        store(alias),
        "-storepass",
        PASS,
        "-storetype",
        "pkcs12");
    return alias;
  }

  private static String pem(String name) {
    try {
      return "-----BEGIN CERTIFICATE-----\n"
          + Base64.getMimeEncoder().encodeToString(rootCertificate(name + "root").getEncoded())
          + "\n-----END CERTIFICATE-----\n";
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static X509Certificate rootCertificate(String alias) throws Exception {
    return (X509Certificate) load(alias).getCertificate(alias);
  }

  private static KeyPair pair(String alias) throws Exception {
    KeyStore store = load(alias);
    return new KeyPair(
        store.getCertificate(alias).getPublicKey(),
        (PrivateKey) store.getKey(alias, PASS.toCharArray()));
  }

  private static KeyStore load(String alias) throws Exception {
    KeyStore store = KeyStore.getInstance("PKCS12");
    try (FileInputStream in = new FileInputStream(store(alias))) {
      store.load(in, PASS.toCharArray());
    }
    return store;
  }

  private static String store(String alias) {
    return DIR.resolve(alias + ".p12").toString();
  }

  private static void keytool(String... args) {
    ArrayList<String> command = new ArrayList<>();
    command.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString());
    command.addAll(List.of(args));
    try {
      Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
      String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
      if (process.waitFor() != 0) {
        throw new IllegalStateException("keytool " + String.join(" ", args) + ": " + output);
      }
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static Path directory() {
    try {
      Path dir = Files.createTempDirectory("attestations");
      dir.toFile().deleteOnExit();
      return dir;
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static byte[] sha256(byte[]... parts) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    for (byte[] part : parts) {
      digest.update(part);
    }
    return digest.digest();
  }

  private static byte[] utf8(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }

  private TestAttestations() {}
}
