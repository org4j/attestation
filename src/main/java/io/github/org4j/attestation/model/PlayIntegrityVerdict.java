package io.github.org4j.attestation.model;

import java.util.List;
import org.jspecify.annotations.Nullable;

// Google writes 64-bit numbers as strings.
public record PlayIntegrityVerdict(@Nullable Payload tokenPayloadExternal) {

  public record Payload(
      @Nullable RequestDetails requestDetails,
      @Nullable AppIntegrity appIntegrity,
      @Nullable DeviceIntegrity deviceIntegrity) {}

  public record RequestDetails(
      @Nullable String requestPackageName,
      @Nullable String requestHash,
      @Nullable String timestampMillis) {}

  public record AppIntegrity(
      @Nullable String appRecognitionVerdict,
      @Nullable String packageName,
      @Nullable List<String> certificateSha256Digest,
      @Nullable String versionCode) {}

  public record DeviceIntegrity(@Nullable List<String> deviceRecognitionVerdict) {}
}
