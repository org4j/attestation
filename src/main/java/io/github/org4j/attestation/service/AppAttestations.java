package io.github.org4j.attestation.service;

import io.github.org4j.attestation.enums.Platform;
import java.util.List;
import java.util.Optional;

public class AppAttestations {

  private final List<AppAttestation> verifiers;

  public AppAttestations(List<AppAttestation> verifiers) {
    this.verifiers = verifiers;
  }

  public Optional<AppAttestation> find(Platform platform) {
    return verifiers.stream().filter(verifier -> verifier.platform() == platform).findFirst();
  }
}
