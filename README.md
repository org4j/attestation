# attestation

Checks that a key was made in a phone's secure hardware, by the app, on a phone in good standing:
Android key attestation and Apple App Attest, behind one interface. The app decides which platform
a request comes from and what the challenge is.

```groovy
implementation libs.attestation
integrationTestImplementation testFixtures(libs.attestation)
```

## The interface

`KeyAttestation.verify(key, attestation, challenge)`, one bean per platform: `AndroidKeyAttestation`
once `org4j.attestation.android.package-name` is set, `AppleAppAttestation` once
`org4j.attestation.apple.app-id` is. `KeyAttestations.find(platform)` gives the one for a
`Platform` (`ANDROID`, `IOS`), or none when that platform isn't set; the app maps its own device
types onto `Platform`. A refusal is a `GeneralException`: `ATTESTATION_REFUSED`, or
`ATTESTATION_UNAVAILABLE` while Google's revocation list can't be had.

| Platform | Accepted when |
|---|---|
| Android | the chain leads to a set root and nothing in it is on Google's revocation list; the key is in hardware, on a locked phone with verified boot; the challenge is the app's; the app's package and signing certificate are the set ones; the app, Android and its security patch are no older than set; the key was made within `max-age` |
| iOS | App Attest's object checks out against Apple's root, for the set App ID and the challenge; iOS is no older than set; Apple's certificate was issued within `max-age` |

## Settings

| Setting | |
|---|---|
| `org4j.attestation.max-age` | how old an attestation may be, either way; 5 minutes by default |
| `org4j.attestation.android.roots`, `.package-name`, `.signers` | Google's roots (PEM), the app's package and its signing certificates' SHA-256 fingerprints |
| `org4j.attestation.android.min-app-version`, `.min-os-version`, `.min-patch-level` | oldest app version code, Android major version and patch (yyyyMM); 0 accepts any |
| `org4j.attestation.android.revocation-url` | Google's revocation list; Google's own address by default |
| `org4j.attestation.apple.root`, `.app-id` | Apple's App Attestation root (PEM) and the app's App ID |
| `org4j.attestation.apple.min-os-version` | oldest iOS version; empty accepts any |
| `org4j.attestation.apple.development` | whether App Attest's development environment is accepted; never in production |

Google's revocation list is fetched at the first Android check and, with scheduling on
(`@EnableScheduling`), every hour after. While Google can't be reached the last list stays; with
none yet, Android attestations are refused as unavailable and the failure is logged at error.

## Tests

`TestAttestations` (test fixtures) issues attestations from its own roots: set
`androidRoots()`, `appleRoot()`, `PACKAGE`, `SIGNER` and `APP_ID`, and serve `revocationList()` at
the revocation URL.
