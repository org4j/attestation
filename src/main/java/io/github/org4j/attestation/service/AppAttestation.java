package io.github.org4j.attestation.service;

import io.github.org4j.attestation.enums.Platform;

// The token is made for one request: for SHA-256 of the request's text, in UTF-8, which the app
// decides. A refusal is a GeneralException, as KeyAttestation's (ATTESTATION_UNAVAILABLE while
// Google can't be reached).
public interface AppAttestation {

  Platform platform();

  void verify(String token, String request);
}
