package io.github.org4j.attestation.client;

import io.github.org4j.attestation.enums.AttestationExceptionStatus;
import io.github.org4j.attestation.model.AndroidRevocationList;
import io.github.org4j.error.exception.GeneralException;
import java.util.Map;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

// While Google can't be reached the last list stays; with none yet, nothing is accepted.
@Slf4j
public class GoogleAttestationClient {

  private final RestClient google;
  private volatile @Nullable Set<String> revoked;

  public GoogleAttestationClient(RestClient google) {
    this.google = google;
  }

  public Set<String> findRevokedSerials() {
    if (revoked == null) {
      refresh();
    }
    Set<String> found = revoked;
    if (found == null) {
      throw new GeneralException(AttestationExceptionStatus.ATTESTATION_UNAVAILABLE);
    }
    return found;
  }

  @Scheduled(fixedDelayString = "PT1H")
  synchronized void refresh() {
    try {
      AndroidRevocationList list = google.get().retrieve().body(AndroidRevocationList.class);
      Map<String, AndroidRevocationList.Entry> entries = list == null ? null : list.entries();
      if (entries == null) {
        log.error("Google's Android revocation list came empty");
        return;
      }
      revoked = Set.copyOf(entries.keySet());
    } catch (RestClientException e) {
      log.error("Google's Android revocation list was not fetched", e);
    }
  }
}
