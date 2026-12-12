package io.github.org4j.attestation.client;

import com.google.auth.oauth2.AccessToken;
import com.google.auth.oauth2.GoogleCredentials;
import io.github.org4j.attestation.constant.AttestationConstants;
import io.github.org4j.attestation.enums.AttestationExceptionStatus;
import io.github.org4j.attestation.model.PlayIntegrityRequest;
import io.github.org4j.attestation.model.PlayIntegrityVerdict;
import io.github.org4j.error.exception.GeneralException;
import java.io.IOException;
import java.io.UncheckedIOException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

@Slf4j
public class GooglePlayIntegrityClient {

  private final RestClient google;
  private final GoogleCredentials credentials;
  private final String packageName;

  public GooglePlayIntegrityClient(
      RestClient google, GoogleCredentials credentials, String packageName) {
    this.google = google;
    this.credentials = credentials;
    this.packageName = packageName;
  }

  // Google answers 400 to a token it can't decode: a forged or broken token, not an outage.
  public PlayIntegrityVerdict.Payload decode(String token) {
    PlayIntegrityVerdict verdict;
    try {
      verdict =
          google
              .post()
              .uri(AttestationConstants.PLAY_INTEGRITY_DECODE, packageName)
              .headers(headers -> headers.setBearerAuth(accessToken()))
              .contentType(MediaType.APPLICATION_JSON)
              .body(new PlayIntegrityRequest(token))
              .retrieve()
              .body(PlayIntegrityVerdict.class);
    } catch (HttpClientErrorException.BadRequest e) {
      throw new GeneralException(AttestationExceptionStatus.ATTESTATION_REFUSED, e);
    } catch (RestClientException | UncheckedIOException e) {
      log.error("Play Integrity could not decode a token", e);
      throw new GeneralException(AttestationExceptionStatus.ATTESTATION_UNAVAILABLE, e);
    }
    if (verdict == null || verdict.tokenPayloadExternal() == null) {
      throw new GeneralException(AttestationExceptionStatus.ATTESTATION_REFUSED);
    }
    return verdict.tokenPayloadExternal();
  }

  private String accessToken() {
    try {
      credentials.refreshIfExpired();
      AccessToken token = credentials.getAccessToken();
      if (token == null) {
        throw new IOException("Google gave no access token");
      }
      return token.getTokenValue();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
