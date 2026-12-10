package io.github.org4j.attestation.enums;

import io.github.org4j.error.exception.StatusThrowable;

public enum AttestationExceptionStatus implements StatusThrowable {
  ATTESTATION_REFUSED,
  ATTESTATION_UNAVAILABLE;

  @Override
  public String getType() {
    return name();
  }
}
