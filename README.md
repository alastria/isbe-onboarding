# Onboarding in ISBE with eIDAS certificate of representation

This project implements the onboarding application of ISBE, where the users are authenticated using their eIDAS certificate of representation.

The eIDAS certificate of the users is validated against the EU Trusted Lists (https://eidas.ec.europa.eu/efda/trust-services/browse/eidas/tls), ensuring the association of the certificate with the real-world identity of the user, as a natural person who is a legal representative of an organization.

## Deployment

The deployment of this project is very simple using Docker. With other infrastructure, it should be very simple to map into its requirements.

The project includes a Dockerfile which can be used to generate a Docker image. When creating a container instance, the folowing environment variables have to be provided.

- `PROFILE`: Optional. The profile to use. If you omit it, the default is `local`. The available profiles are `isbe-dev`, `isbe-pre`, `isbe-pro`.
- `SMTP_USERNAME`: The username for the SMTP server used to send emails to the end-users.
- `SMTP_PASSWORD`: The password for the SMTP server.
- `TSA_URL`: The RFC 3161 endpoint of the TSA (Timestamping Authority), used to timestamp the act of user acceptance of the terms of service. Required for `isbe-dev`, `isbe-pre` and `isbe-pro` (HTTPS only); the `local` profile defaults to the provider's pre-production endpoint.
- `TSA_USER`: The username for the TSA server (or `TSA_USER_FILE` with the path of a mounted secret).
- `TSA_PASSWORD`: The password for the TSA server (or `TSA_PASSWORD_FILE` with the path of a mounted secret).

The `PROFILE` environment variable is used to select the profile to use for a deployment in ISBE. The available profiles are `isbe-dev`, `isbe-pre` and `isbe-pro`. Selecting a profile will configure the application with the appropriate values for the target environment.

The SMTP and TSA variables are required for all profiles; there are no built-in credentials and the server refuses to start if any of them is missing or invalid. You should ask your systems administrator for the appropriate values for your environment.

The TSA integration (trust store, verification policy, optional variables, metrics, how to verify stored evidence) is documented in [tsaservice/README.md](tsaservice/README.md).

## Configuration Reference

The following environment variables can be used to override configuration values of the standard profiles:

| Variable | Description | Default |
|----------|-------------|---------|
| `CERTAUTH_URL` | Base URL for the CertAuth service | Profile dependent |
| `CERTAUTH_PORT` | Port for CertAuth service | `8010` |
| `CERTSEC_URL` | URL for the mTLS CertSec service | Profile dependent |
| `CERTSEC_PORT` | Port for CertSec service | `8011` |
| `ONBOARD_URL` | URL for the Onboard service | Profile dependent |
| `ONBOARD_PORT` | Port for Onboard service | `8012` |
| `TSA_URL` | Timestamp Authority URL (HTTPS) | Required except in `local` |
| `TSA_TRUST_ANCHORS_FILE` | PEM file with the TSA trust anchors | Embedded DigitelTS root |
| `TSA_TRUST_ANCHOR_SHA256` | SHA-256 pins of the trust anchors | None |
| `TSA_INTERMEDIATES_FILE` | PEM file with extra TSA intermediate CAs | None (the embedded DigitelTS CA TSA G1 is always offered when a configured anchor issued it) |
| `TSA_CA_CERT_URL` | Legacy: download the TSA root at start-up (requires a pin) | Unset |
| `TSA_HASH_ALGORITHM` | `sha256`, `sha384` or `sha512` | `sha512` |
| `TSA_POLICY_OID` | Required TSA policy OID | None |
| `TSA_NONCE` | Send and require an RFC 3161 nonce | `true` |
| `TSA_TIMEOUT` | Timeout of TSA requests | `30s` |
| `TSA_REVOCATION_CHECK` | `none` or `crl` | `none` |
| `MANAGEMENT_URL` | Management Service URL | Profile dependent |
| `CEDED_SEAL_HOLDER_ORG_ID` | `organizationIdentifier` of the holder of ceded seals; `off` disables them | `VATES-G87936159` in `local` and `isbe-dev`, off in `isbe-pre` and `isbe-pro` |
| `CEDED_SEAL_POLICY_OIDS` | Comma-separated certificate policy OIDs a ceded seal must have | None (any policy) |
| `CERTAUTH_LOGS_NOCOLOR` | Set to "true" to disable log coloring | `false` |

## Manually approved certificates

Some organizations hold certificates that are not qualified eIDAS certificates, or that lack the
usual attributes (`organizationIdentifier`, `serialNumber`). Adding such a certificate to the
`approved_certificates` table is the only step to approve it for one organization, in every
profile. The approval is a source of trust **alternative** to the eIDAS validation:

| | eIDAS validation | Manual approval |
|---|---|---|
| Trust comes from | EU Trusted Lists, via EU DSS | The `approved_certificates` row (SHA-256 of the certificate) |
| Organization | `organizationIdentifier` of the certificate | `organization_identifier` of the row (it must match the certificate, if the certificate has one) |
| Checked by the application | Validity period, EU DSS (chain, qualification, revocation) | Validity period, key strength (RSA ≥ 2048, P-256/384/521, Ed25519), key usage (`digitalSignature`, `clientAuth` when present), not a CA |
| Revocation | Checked by EU DSS | **Manual**: ISBE withdraws the approval |
| Marked as eIDAS | Yes | Never |

Certificates that are not approved follow the usual eIDAS flow. Being approved never grants
administration rights. If the whitelist cannot be queried, the certificate is rejected. Approve only
certificates that cannot pass the eIDAS validation: an approved qualified certificate is not
checked by EU DSS either.

**Infrastructure requirements.** The certificate is read only from the `tls-client-certificate`
header (breaking change: `X-Amzn-Mtls-Clientcert` is no longer read, so a proxy that only sends that
header must be changed to send `tls-client-certificate`). The reverse proxy must require the client
certificate in the TLS handshake (proof of possession of the private key), always set that header
from the handshake and never forward a value sent by the client, and the CertSec port must only be
reachable through it.

**Before deploying (mandatory).** Before CS-407, a row only assigned an organization identifier to
a certificate without one, and the certificate was still validated by EU DSS. With CS-407 every row
is trusted without EU DSS. Review every existing row and, for each certificate:

- if ISBE accepts to trust it manually (and to revoke it manually), approve it again, recording it in
  the comment:
  `UPDATE approved_certificates SET comment = 'Re-approved for CS-407 by <who> on <date>: <how it was verified>' WHERE certificate_sha256 = '<sha256>';`
- otherwise delete the row. A certificate with its own `organizationIdentifier` then keeps the eIDAS
  validation as before. A certificate without it can no longer authenticate: keeping the eIDAS
  validation together with an assigned organization identifier is not supported.

```sql
SELECT certificate_sha256, organization_identifier, comment, created_at FROM approved_certificates;
```

**Approving a certificate**, after verifying the identity of the organization out of band
(`certificate_sha256` is the SHA-256 of the DER certificate in lowercase hex, e.g.
`openssl x509 -in cert.pem -outform DER | sha256sum`):

```sql
INSERT INTO approved_certificates (certificate_sha256, organization_identifier, comment)
VALUES ('<sha256>', 'NTRNL-12345678', 'Approved by <who> on <date>: <how it was verified>');
```

Optionally, the row can also hold the `serial_number`, `given_name` and `surname` of the certificate
holder, as verified by ISBE during the approval. They only complete the attributes the certificate
lacks, and they are used exactly as entered, without any format check or normalization. If the
certificate has the attribute with a different value, the approval is rejected. Changing them
invalidates the authentication processes and SSO sessions that used the previous values. They give the tokens the `user_identifier`, `serial_number`,
`given_name`, `family_name` and `user` claims required, for example, to issue credentials. Leave them
NULL when they were not verified: existing rows keep working as before.

```sql
UPDATE approved_certificates SET serial_number = '<verified identifier>', given_name = '<given name>',
    surname = '<surname>' WHERE certificate_sha256 = '<sha256>';
```

**Manual revocation.** ISBE does not check the revocation of approved certificates, so it must
withdraw the approval as soon as the certificate is compromised, revoked or no longer represents
the organization:

```sql
DELETE FROM approved_certificates WHERE certificate_sha256 = '<sha256>';
```

From then on (and also once the certificate expires) it can no longer authenticate through the
manual approval, its SSO session is discarded at its next use, and an authentication process in
progress cannot continue nor obtain tokens. Withdrawing the approval only removes the manual trust:
a certificate that passes the eIDAS validation (with its own `organizationIdentifier`) can still
authenticate through eIDAS, as any other qualified certificate; its revocation is then up to its
issuer. Tokens already issued stay valid until they expire, and the registration of the organization
is not removed.

## Ceded seals

A company without an eIDAS certificate of its own (typically a foreign one) can register with a
qualified electronic seal that Alastria obtains **in its own name** and cedes to the company. The
seal carries Alastria's `organizationIdentifier`; the company is named only in the `CN`, which
follows the pattern of the certificates of representatives: the person who represents the company,
then the canonical identifier of the company in the ETSI EN 319 412-1 format in `(R: …)`. The `CN`
has at most 64 characters (RFC 5280):

```
<identification number> <NAME SURNAMES> (R: <organization identifier>)

12345678Z JUAN GARCIA LOPEZ (R: VATES-B90000006)
123456789 JEAN DUPONT (R: VATFR-FR12345678901)
123456789 JAN DE VRIES (R: VATNL-NL123456789B01)
```

Only the identifier in `(R: …)` identifies the company. The person is informative: the number
states no scheme nor country, so it never becomes an identifier, and the name only prefills the
representative in the contract form, where the user can change it.

What QTSPs (DigitelTS) must put in the seal:

- `CN`: as above. The identifier in `(R: …)` carries its ETSI prefix and the country of the company
  (`VATFR-…`, `NTRDE-…`; Greece is `VATEL-`), in upper case and without spaces or separators. It
  must have **a single `-` followed by a letter**, because the DID signer rejects anything else
  (see [Downstream restrictions](#downstream-restrictions)):
  - VAT: the VAT number of the company, in any of its official spellings. CertSec writes it with
    its country prefix when the national number begins with a digit (`VATFR-12345678901` becomes
    `VATFR-FR12345678901`, as in VIES), so it is best to ask for that form, which is the one that
    ends up in the DID. This is the preferred identifier whenever the company has a VAT number.
  - `NTR`, `PSD` or national scheme: only if the number of the register begins with a letter and
    has no `-` (`NTRDE-HRB123456`). Otherwise Alastria chooses an identifier that fits, as with the
    manually approved certificates (`NTRGB-ISBELAB0001`).
  If the `CN` does not fit in 64 characters, the name is shortened, never the `(R: …)`.
- No `givenName` nor `surname`, even though the `CN` names a person: with them the certificate is
  taken as a representative of Alastria and authenticates Alastria.
- The rest of the subject is Alastria's (`organizationIdentifier`, `serialNumber`, `O`, `C=ES`).
- Ideally a certificate policy specific to ceded seals, to set in `CEDED_SEAL_POLICY_OIDS`.

CertSec takes any certificate of the holder (`CEDED_SEAL_HOLDER_ORG_ID`) without `givenName` and
`surname` as a seal of the holder. It then registers the organization of the `CN` instead of the
holder: its identifier becomes the `organizationIdentifier` and its country code the country. A seal
of the holder whose `CN` does not follow the format or does not name another organization is
rejected, so it never acts as the holder. Certificates of the holder that identify a person (its representatives) are not affected.
`LEI` identifiers are not accepted, because their country code (`XG`) is not a country. The
identifier is turned into its canonical form (see below). The seal is
still validated as eIDAS by CertAuth. The user enters the name of the organization in the contract
form and confirms the name of the representative. `CEDED_SEAL_POLICY_OIDS` can restrict ceded seals to the
certificate policies of the QTSP.

### Identity of a ceded seal

Every seal that Alastria cedes has the same holder attributes (its `organizationIdentifier`, its
NIF in `serialNumber`, its name, address and unit). None of them identifies the beneficiary, so
CertSec does not edit the subject of the seal: it builds an **effective subject** for the
beneficiary from scratch and keeps the subject of the seal apart, unmodified, as evidence.

| Claim (ID token / access token) | Ordinary seal | Ceded seal |
| --- | --- | --- |
| `sub`, `organization_identifier`, `mandator.organizationIdentifier` | `organizationIdentifier` of the certificate | identifier of the beneficiary (`(R: …)` of the `CN`) |
| `user_identifier`, `serial_number`, `mandatee.id`, `mandatee.employeeId`, `mandator.serialNumber` | `serialNumber` of the certificate (the organization's NIF) | identifier of the beneficiary |
| `mandator.id` (DID) | `did:elsi:` + `organizationIdentifier` | `did:elsi:` + identifier of the beneficiary |
| `organization`, `name`, `mandator.organization` | `O` of the certificate | name registered in the contract form |
| `country` | `C` of the certificate | country of the identifier of the beneficiary |
| `given_name`, `family_name`, address, unit | from the certificate | none (a seal identifies no person, and none is made up) |
| `common_name`, `commonName` | `CN` of the certificate | `CN` of the seal, as written (it includes the person of the `CN`) |
| `eidas_cert` | the certificate | the seal, as issued to Alastria (evidence) |
| `ceded_seal`, `certificate_holder` | absent | `true`, and the `organization_identifier`, `serial_number`, `organization` and `country` of Alastria |

As with any seal, the principal of a ceded seal is the organization itself. Its identifier is
derived from the `CN`, so it stays the same when the seal is renewed. It is unique per
beneficiary, and its ETSI prefix (`VAT`, `NTR`, `PSD`, `xx:`) is reserved for legal persons, so it
cannot match a natural person's identifier (`IDC`, `PAS`, `PNO`, `TIN` or a bare national number).
The registration, TMF, Management (and hence the powers), the SSO session and the tokens all use
the beneficiary. The holder appears only in `certificate_holder`. Relying parties must never use
that claim, nor the subject of `eidas_cert`, to identify the user or its organization.

### Canonical identifier of a ceded seal

The identifier in `(R: …)` is the only source of the beneficiary's identity, so CertSec turns it
into one **canonical** `organizationIdentifier` (`orgid.Canonical`) before anything else sees it.
The registration, the contract form, the ID and access tokens, Management, TMF and the credential
issuer all receive that value, and the DID and the TMF id are always derived from it:

```
organizationIdentifier = VATES-B90000006
DID                    = did:elsi:VATES-B90000006
TMF organization id    = urn:ngsi-ld:organization:did:elsi:VATES-B90000006
```

| Identifier in `(R: …)` | Canonical | Rule |
| --- | --- | --- |
| `VATES-B90000006`, `vates-b90000006`, `VATES-ESB90000006`, `VATES-B-90000006`, `ES:VAT-B90000006` | `VATES-B90000006` | |
| `VATFR-12345678901`, `VATFR-FR12345678901` | `VATFR-FR12345678901` | a digit-first VAT number takes its country prefix |
| `VATDE-123456789`, `vatde-DE123456789` | `VATDE-DE123456789` | VAT numbers are upper-cased |
| `VATAT-U12345678`, `VATAT-ATU12345678` | `VATAT-U12345678` | a letter-first VAT number does not |
| `VATGR-123456789`, `VATEL-123456789` | `VATEL-EL123456789` | Greece is `EL` in the EU VAT system |
| `VATCH-CHE-123.456.789` | `VATCH-CHE123456789` | separators are removed; no known format: nothing else changes |
| `VATBR-12345678000190` | `VATBR-BR12345678000190` | any country, any format |
| `VATES-B9000000` | `VATES-B9000000` | a number that does not fit its national format is accepted as it is |
| `NTRDE-HRB123456` | `NTRDE-HRB123456` | register numbers keep their case |
| `NL:KVK-A12345678`, `nl:KVK-A12345678` | `NL:KVK-A12345678` | |
| `NTRNL-12345678`, `NL:KVK-12345678`, `NTRNL-KVK-12345678`, `VATES-12345678Z` | rejected | no single `-` followed by a letter (DID signer) |
| `B90000006`, `FR12345678901` | rejected | no ETSI prefix: scheme and country not stated |
| `VATXX-…`, `NTREU-…`, `LEIXG-…` | rejected | not a country |
| `NTRIT-MI/1234567`, `VATES-B 90000006` | rejected | `/`, spaces or other characters an identifier cannot have |

The rules:

- The scheme and the country come **only** from the ETSI prefix in `(R: …)`. The `C=ES` of the seal
  is Alastria's and is never used, the number of the person is never used, and a bare identifier is
  rejected instead of being given a prefix.
- The country must be an ISO 3166-1 alpha-2 code of a country. VAT identifiers also accept the EU
  VAT prefixes `EL` (Greece) and `XI` (Northern Ireland).
- Any official number is accepted as the QTSP writes it: it is never validated against a national
  format, so unusual international numbers are not rejected. Only what carries no information is
  normalized: the case of the prefix and of VAT numbers, separators in VAT numbers, `GR` for
  Greek VAT numbers (`EL`), the national scheme spelling of an ETSI type (`ES:VAT-`), and a
  repeated country prefix in EU, `XI` and `GB` VAT numbers when it certainly is one (the rest fits
  the national format and the whole does not: `VATFR-FR123456789` is kept, `FR` are its check
  characters).
- The identifier must have a single `-` followed by a letter (see the DID signer below). A VAT
  number whose national part begins with a digit is written with its country prefix, as in VIES
  (`VATFR-FR12345678901`): an official form of the same number, not a made-up letter. Spain keeps
  the form of the existing registrations (`VATES-B90000006`), and a Spanish number that begins with
  a digit is the NIF of a natural person, which is rejected. `NTR`, `PSD` and national scheme
  numbers cannot get a letter without making one up, so those without one (`NTRNL-12345678`) are
  rejected until the signer accepts them; Alastria can use the VAT number of the company instead.
- `NTR`, `PSD` and national scheme numbers keep their case: the register defines them. They may
  only have letters, digits and `.` after the `-`.
- The result is deterministic and idempotent, and `orgid.NormalizeOrganizationIdentifier` (the
  ordinary flow) leaves it unchanged. A company that registers with a ceded seal and later with a
  seal in its own name is therefore the same organization.

Ordinary and manually approved certificates are not affected: they keep using
`NormalizeOrganizationIdentifier`.

#### Downstream restrictions

These components outside this repository restrict the identifier. A ceded seal makes them more
likely to be hit, because its beneficiaries are typically foreign:

- **DID signer** (`isbe-identity-did-signer`, `src/auth.py`, `check_organization_identifier`): it
  rejects the `organization_identifier` of the token unless it has exactly one `-` and a **letter
  right after it**, to keep personal NIFs (`VATES-12345678Z`) out. It has done so since December
  2025; it went unnoticed while every organization was Spanish (`VATES-` + the NIF of a legal
  person, which begins with a letter). Ceded seals guarantee that form: VAT numbers that begin with a
  digit are written with their country prefix (`VATFR-FR12345678901`), and any other identifier
  without a letter after a single `-` is rejected. Ordinary certificates are not checked: a foreign
  company with its own certificate (`VATFR-12345678901`, `NTRNL-12345678`) can register but not
  create its DID.
- **TMF** (`isbetmf`): it adds or removes the `did:elsi:` and `urn:ngsi-ld:organization:` prefixes
  and compares the rest exactly, so case matters. This is why the identifier must be canonical
  before it reaches TMF (ISBECORE-421).
- **Management** and the portal: they pass the value through, URL-encoded in Management but not in
  the portal, where a `/` would break the URLs. Ceded seals therefore reject identifiers with `/`.

#### Limitations (onboarding v2)

The canonical form is enforced only for ceded seals. The global identification model is unchanged:

- The ordinary flow keeps `NormalizeOrganizationIdentifier`. It accepts any 2-letter country, keeps
  the case of the VAT number (`VATES-b1`), keeps the VAT number as the certificate writes it and
  gives bare values the prefix `VAT` + the `C` of the certificate. A foreign company whose own
  certificate has `VATFR-12345678901` would be a different organization from the same company
  registered with a ceded seal (`VATFR-FR12345678901`), and could not use the DID signer.
- `VATGR-` and `VATEL-` are both possible in ordinary certificates; ceded seals only accept `VATEL-`.
- VAT numbers outside the EU, `XI` and `GB` are not validated, and a repeated country prefix is kept.
- `NTR`, `PSD` and national scheme identifiers whose number begins with a digit (most registers)
  cannot be used as they are: Alastria has to choose another identifier for the company.
- Identifiers already stored are not migrated.

Onboarding v2 should apply one canonicalization to every certificate, migrate the stored
identifiers, and agree the format with the DID signer, TMF, Management and the credential issuer:
the signer should check the ETSI prefix instead of the first character after the hyphen.

## Observability

The onboard application exposes Prometheus metrics at the `/metrics` endpoint of the CertAuth service. 
These metrics include standard Go runtime metrics, HTTP request metrics and the TSA metrics
(`tsa_requests_total`, `tsa_request_duration_seconds`, `tsa_errors_total`, `tsa_verification_failures_total`,
see [tsaservice/README.md](tsaservice/README.md#observability)).

### Endpoint
`GET /metrics`

No authentication is currently required for this endpoint.

### Metric Labels
All HTTP metrics include the following common labels:
- `service`: "certauth" (The name of this service)
- `method`: HTTP method (e.g., "GET", "POST")
- `path`: The registered route path (e.g., "/health", "/oidc/authorize")
- `status`: HTTP status code (e.g., "200", "500")

### HTTP Metrics

#### `http_requests_total`
- **Type**: Counter
- **Description**: Total number of HTTP requests processed, partitioned by status code, method, and path.
- **Usage**: Use `rate()` to calculate requests per second (RPS).

#### `http_request_duration_seconds`
- **Type**: Histogram
- **Description**: The duration of HTTP requests in seconds.
- **Buckets**: Default buckets are used (def `[.005 .01 .025 .05 .1 .25 .5 1 2.5 5 10]`).
- **Usage**: Use `histogram_quantile(0.95, ...)` to calculate 95th percentile latency.

#### `http_requests_in_progress_total`
- **Type**: Gauge
- **Description**: The number of inflight requests currently being processed.

### Runtime Metrics
Standard Go runtime metrics are also exposed, including:
- `go_goroutines`: Number of goroutines that currently exist.
- `go_memstats_*`: Memory usage statistics.
- `process_cpu_seconds_total`: Total user and system CPU time spent in seconds.


## The authentication flow

The overall flow is the following. There are several actors:

- The application, acting as an OpenID Relying Party (RP). When the application wants to authenticate a user, it uses the OIDC Authentication Code Flow to pass control to the CertAuth server, which acts as an OpenID Provider (OP). The OP runs in a domain of its own (e.g. certauth.mycredential.eu).
- The OpenID Provider (OP) authenticates the user. It presents a screen describing what is going to happen, and allows the user to click a button to request the eIDAS certificate from the browser. It asks for consent to the user.
- The button redirects the user to another domain (eg. certsec.mycredential.eu). This domain is configured in the reverse proxy (we use Caddy for the examples, but any other reverse proxy would work with the proper configuration) to ask for a client certificate.

For example, in Caddy it is done with:

```
(client_auth) {
    tls {
        client_auth {
            mode require
        }
    }
}
```

- When the user's browser starts the TLS session, it presents a popup to the user to select one of the certificates in the keystore of the user machine. It even allows the user to use a smartcard or any other supported mechanism in the client machine.

- The user selects the certificate to be used (we require an eIDAS certificate, more on this later), and the browser starts the TLS session. The reverse proxy then sends the certificate to our server (at the internal port assigned to the domain certsec.mycredential.eu). In Caddy, this is done with:

```
certsec.mycredential.es {
    import client_auth
    reverse_proxy localhost:8090 {
        header_up tls-client-certificate {http.request.tls.client.certificate_der_base64}
    }   
}
```

- Caddy sends the certificate in the HTTP header `tls-client-certificate`, the only one the application reads.
- Our application receives the certificate, decodes it and extracts the user information from the certificate, mainly the Subject field.
- For this application, we require the certificate to be an "organizational" certificate, that is, either a certificate for seals (QSeal), or a certificate of representation (a QSign where the user is associated to the organization that represents). In both certificates, the Subject field contains the `organizationIdentifier` (OID 2.5.4.97). For details, see the `x509util` package in this project.
- Once this is done, the certsec.mycredential.eu server sends back to the certauth.mycredential.eu server the information about the user (essentially the fields in the Subject field of the certificate).
- The certauth server then responds back to the RP using the standard OIDC mechanism (specifically Authentication Code Flow). The user information is in the ID Token, as usual, using the standard claims when appropriate, but with claims defined to suit our needs if there are no standard claims.
- The RP then uses that information to welcome the user or whatever the application requires. The RP can also request an access token from the OP. In our simple OP, we will not support token refresh.



NOTE:
This server is based on code from [ORY Fosite example](https://github.com/ory/fosite-example) for the OpenID Provider functionality. The code maintains the copyright and attributions, but it removes unneccesary code to help keep this server simple and understandable.

# Development Guide & Workflow

We use the development workflow described below. It is designed for small teams, to be simple and with predictable deployments.

---

## 1. Branches and Environments

The repository maintains two permanent branches connected to deployment environments:

| Branch | Target Environment | Description | Direct Push Allowed? |
| :--- | :--- | :--- | :--- |
| `main` | **Production** | Production-ready, stable releases. | ❌ No (PR only) |
| `development` | **Testing** | Active integration branch. Automatically deployed to the testing and preproduction environments. | ❌ No (PR only) |
| `feat/*`, `fix/*` | Local / Preview | Short-lived feature and bug fix branches. | ✅ Author only |

---

## 2. Branch Naming Conventions

All temporary branches must follow the standard categorized structure using forward slashes (`/`):

```text
<category>/<short-description>
```

### Categories (`<category>`)

- `feat/` — New feature or capability (e.g. `feat/oidc-memory-cache`, `feat/42-error-pages`)
- `fix/` — Bug fix (e.g. `fix/cert-validation-null-check`, `fix/88-port-mismatch`)
- `refactor/` — Code restructuring with no behavior changes (e.g. `refactor/errl-formatting`)
- `chore/` — Build system, CI, dependencies, or tool updates (e.g. `chore/bump-go-1-25`)
- `docs/` — Documentation changes only (e.g. `docs/update-readme`)
- `test/` — Adding or modifying unit/integration tests (e.g. `test/x509-parser`)

### Rules
1. **Lowercase and hyphens only (`kebab-case`)**:
   - ✅ `feat/custom-errors`
   - ❌ `feat/custom_errors`
   - ❌ `feat/CustomErrors` (mixing cases causes issues across Linux, macOS, and Windows filesystems).
2. **Keep it concise**: 2 to 4 words describing the functional area.
3. **No standalone prefixes**: Never create a branch named solely `feat` or `fix`, as Git's directory-based ref storage will prevent creating child branches like `feat/login`.

---

## 3. Developer Lifecycle

### Step 1: Start from the Latest `development`
Before starting any new work, update your local `development` branch and branch off it:

```bash
git checkout development
git pull origin development
git checkout -b feat/your-feature-name
```

### Step 2: Code & Local Verification
Before opening a Pull Request, format the code and run all tests locally:

```bash
# Format source code
go fmt ./...

# Run static analysis
go vet ./...

# Run unit tests
go test ./...
```

### Step 3: Push and Open a PR into `development`
Push your branch to GitHub:

```bash
git push -u origin feat/your-feature-name
```

1. Open a Pull Request on GitHub:
   - **Base:** `development` $\leftarrow$ **Compare:** `feat/your-feature-name`
2. Request a review from a teammate.
3. Once approved, merge using **"Squash and merge"** (to keep history clean).
4. Delete the remote feature branch.
5. CI/CD will deploy `development` to the **Testing environment** for end-to-end verification.

### Step 4: Promote to Production (`development` $\rightarrow$ `main`)
When features on `development` are verified in DEV and PRE and ready for release:

1. Open a Pull Request from `development` to `main`:
   - **Base:** `main` $\leftarrow$ **Compare:** `development`
2. Merge using **"Create a merge commit"** (records the release milestone).
3. CI/CD automatically deploys `main` to **Production**.

### Step 5: Post-Release Synchronization
Because GitHub creates a merge commit on `main`, pull that commit back into `development` right after the release to ensure `development` stays up-to-date with `main` (`0 behind`):

```bash
git checkout development
git pull origin main
git push origin development
```

---

## 4. Commit Message Guidelines

We follow the [Conventional Commits](https://www.conventionalcommits.org/) convention:

```text
<type>: <short imperative summary>
```

### Examples
- `feat: display specific error message when personal certificates are rejected`
- `fix: update healthcheck port to match server configuration in Dockerfile`
- `refactor: replace fmt.Errorf with errl.Errorf for improved error handling`
- `docs: add development workflow and branching guide`

---

## 5. Recommended Repository Settings (Admins)

To protect the workflow across the team, configure the following in the GitHub repository settings:

1. **Branch Protection Rules** (`Settings` $\rightarrow$ `Branches`):
   - Protect both `main` and `development`.
   - Enable **Require a pull request before merging**.
   - Require at least 1 approval.
   - Require status checks (e.g., CI tests) to pass before merging.
2. **Auto-delete head branches** (`Settings` $\rightarrow$ `General`):
   - Enable **Automatically delete head branches** to avoid clutter from merged feature branches.
3. **Merge Button Configurations**:
   - Allow **Squash merging** (ideal for `feature/*` $\rightarrow$ `development`).
   - Allow **Merge commits** (ideal for `development` $\rightarrow$ `main`).


## 6. Quick Start (Local Development)

To run the application locally with Docker:

### Prerequisites
1. Docker and Docker Compose installed
2. Add to `/etc/hosts`:
   ```bash
   127.0.0.1 certauth.localhost
   127.0.0.1 certsec.localhost
   127.0.0.1 onboard.localhost
   ```

### Setup and Run

```bash
# 1. Create test certificates
chmod +x create-test-cert.sh && ./create-test-cert.sh

# 2. (macOS) Install CA certificate to avoid browser warnings
chmod +x install-cert.sh && ./install-cert.sh

# 3. Import client certificate to your browser
# Import certs/client.p12 (password: test)

# 4. Start services
docker-compose up -d

# 5. Open browser
# Visit https://onboard.localhost and test the flow
```

### Local Development Features

When running with `PROFILE=local` (default):
- **Email verification bypass**: Codes displayed on screen, SMTP failures non-blocking
- **Certificate validation**: Self-signed certificates accepted with warnings
- **Test data**: Sample certificates with all required eIDAS fields

### Service URLs
- **Onboard** (user registration): https://onboard.localhost
- **CertAuth** (OpenID Provider): https://certauth.localhost  
- **CertSec** (mTLS authentication): https://certsec.localhost

### Complete Documentation
See [DOCKER_SETUP.md](DOCKER_SETUP.md) for detailed setup, troubleshooting, and configuration options.
