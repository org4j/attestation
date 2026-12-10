package io.github.org4j.attestation.service;

import io.github.org4j.attestation.enums.Platform;
import java.security.PublicKey;

// A refusal is a GeneralException (ATTESTATION_REFUSED, or ATTESTATION_UNAVAILABLE while Google's
// revocation list can't be had); the libraries' own errors never leave the verifier.
public interface KeyAttestation {

  Platform platform();

  void verify(PublicKey key, String attestation, byte[] challenge);
}
