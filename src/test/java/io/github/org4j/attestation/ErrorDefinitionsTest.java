package io.github.org4j.attestation;

import io.github.org4j.error.ErrorDefinitions;
import org.junit.jupiter.api.Test;

class ErrorDefinitionsTest {

  @Test
  void everyErrorIsDefinedInEveryLanguage() {
    ErrorDefinitions.assertComplete("");
  }
}
