package io.github.org4j.attestation.constant;

public final class AttestationConstants {

  public static final String PROPERTIES_PREFIX = "org4j.attestation";
  public static final String ANDROID_PREFIX = PROPERTIES_PREFIX + ".android";
  public static final String APPLE_PREFIX = PROPERTIES_PREFIX + ".apple";
  public static final String PLAY_INTEGRITY_PREFIX = ANDROID_PREFIX + ".play-integrity";
  public static final String PLAY_INTEGRITY_SCOPE = "https://www.googleapis.com/auth/playintegrity";
  public static final String PLAY_INTEGRITY_DECODE = "/v1/{packageName}:decodeIntegrityToken";
  public static final String PLAY_RECOGNIZED = "PLAY_RECOGNIZED";
  public static final String MEETS_DEVICE_INTEGRITY = "MEETS_DEVICE_INTEGRITY";
  public static final String ANDROID_KEY_DESCRIPTION = "1.3.6.1.4.1.11129.2.1.17";
  public static final int ANDROID_ROOT_OF_TRUST = 704;
  public static final int ANDROID_APPLICATION_ID = 709;
  public static final int ANDROID_SECURITY_LEVEL = 1;
  public static final int ANDROID_CHALLENGE = 4;
  public static final int ANDROID_SOFTWARE_ENFORCED = 6;
  public static final int ANDROID_HARDWARE_ENFORCED = 7;
  public static final int ANDROID_DEVICE_LOCKED = 1;
  public static final int ANDROID_VERIFIED_BOOT_STATE = 2;
  public static final int ANDROID_SIGNATURE_DIGESTS = 1;
  public static final int ANDROID_CREATION_TIME = 701;
  public static final int ANDROID_OS_VERSION = 705;
  public static final int ANDROID_PATCH_LEVEL = 706;
  public static final int ANDROID_OS_MAJOR = 10_000;
  public static final String APPLE_OS_VERSION_EXTENSION = "1.2.840.113635.100.8.7";
  public static final int APPLE_OS_VERSION = 1400;

  private AttestationConstants() {}
}
