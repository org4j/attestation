package io.github.org4j.attestation.model;

import java.util.Map;
import org.jspecify.annotations.Nullable;

public record AndroidRevocationList(@Nullable Map<String, Entry> entries) {

  public record Entry(@Nullable String status) {}
}
