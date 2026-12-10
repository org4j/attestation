package io.github.org4j.attestation.service;

import io.github.org4j.attestation.enums.Platform;
import java.util.List;
import java.util.Optional;

public class KeyAttestations {

  private final List<KeyAttestation> verifiers;

  public KeyAttestations(List<KeyAttestation> verifiers) {
    this.verifiers = verifiers;
  }

  public Optional<KeyAttestation> find(Platform platform) {
    return verifiers.stream().filter(verifier -> verifier.platform() == platform).findFirst();
  }
}
