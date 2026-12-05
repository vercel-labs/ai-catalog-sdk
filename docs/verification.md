# Verification utilities

Verification and signing utilities are available from `ai-catalog-sdk`. Authoring validation checks a catalog’s declarations, internal consistency, and JCS input eligibility throughout the complete document. Verification checks signatures, artifact binding, and the applicable authentication and time requirements. Applications decide which endorsements satisfy their requirements.

## Check a catalog endorsement

`checkCatalogEndorsement()` applies the `did:web` Catalog Profile to a catalog's root signature. It resolves the signer's current DID document and selects the authorized assertion key:

```ts
import { checkCatalogEndorsement } from 'ai-catalog-sdk';

const result = await checkCatalogEndorsement(catalog);

if (result.status === 'passed') {
  console.log(catalog.host?.identifier);
}
```

A `passed` result means all of the following hold:

- The selected Signer Profile authenticated `signature.signer` using its current authorized DID assertion key.
- The signature verifies over the complete canonical catalog snapshot.
- The endorsement satisfies its time window with the configured tolerance.
- `host.identifier` is present and equals the authenticated `signature.signer`. The SDK compares the decoded JSON strings exactly and case-sensitively, without URI normalization.

This establishes the snapshot as that declared operator's endorsement. Applications decide which operators they accept; the profile does not establish that the operator is the one expected by a particular application or bind the catalog to its retrieval URL.

The root signature covers nested entries and their signatures as data. It does not independently authenticate their contributors or check their artifact endorsements. Use [entry endorsement checks](#check-a-catalog-entry) when those are required, supplying artifact bytes for URL entries.

### Check a catalog endorsement with a supplied key

Use `checkCatalogEndorsementWithKey()` when your application supplies the verification key and implements its own signer profile or catalog-authorization policy:

```ts
import { checkCatalogEndorsementWithKey } from 'ai-catalog-sdk';

const result = await checkCatalogEndorsementWithKey(catalog, {
  publicKey,
  expectedAlgorithm: 'ES256',
});
```

A `passed` result means the catalog's structure and common root signature declarations, canonical signature, and time window pass under the supplied key and algorithm. The caller selects and applies the signer profile, authenticates and authorizes the key for the exact claimed `signature.signer`, and decides its authority for the catalog. The function performs no network requests and does not compare `host.identifier` with the signer or establish operator attribution.

Both catalog endorsement operations structurally parse the catalog, including nested field shapes, and validate its root signature declarations. They do not run the complete nested authoring checks of [`assertValidCatalog()`](../README.md#author-a-catalog) or independently verify nested endorsements. See [Network and time controls](#network-and-time-controls) for shared evaluation-time options and DID-resolution controls for `checkCatalogEndorsement()`.

### Interpret catalog results

Both catalog endorsement operations return one result directly, such as `{ status: 'passed' }`. They use the [signature failure statuses](#check-signatures-with-a-supplied-key), with `passed` replacing raw signature success after the operation's additional checks. They also return these results:

| Catalog status | Meaning |
| --- | --- |
| `invalid_catalog` | Catalog field shapes or root signature declarations are invalid. `error` is a `CatalogParseError` or `CatalogValidationError` with path-specific `issues`. |
| `not_yet_valid` | Issuance is later than the evaluation time plus tolerance. The preceding declaration and signature checks passed. |
| `expired` | The evaluation time has reached expiration plus tolerance. The preceding declaration and signature checks passed. |
| `passed` | The called catalog operation's checks passed, with the success meaning described above for that function. |

`checkCatalogEndorsement()` additionally returns the following profile and operator outcomes:

| Catalog status | Meaning |
| --- | --- |
| `profile_not_implemented` | The selected signer profile is not implemented. Includes `profile`; no fallback profile is tried. |
| `profile_check_failed` | The root signature or JWS does not satisfy the supported signer profile. `error` explains the failure. |
| `issuer_check_failed` | DID resolution, DID document validation, or key authorization failed. `error` explains the failure. |
| `operator_identifier_missing` | The catalog has no `host.identifier`. |
| `operator_mismatch` | `host.identifier` differs from the authenticated `signature.signer`. |

The two operator outcomes mean signer authentication, snapshot signature verification, and time acceptance succeeded; only then does the SDK check operator attribution. A catalog without its own root signature returns `unsigned`, even if it contains signed entry manifests.

## Check a catalog entry

`checkEntryEndorsements()` validates one captured entry and evaluates its selected Trust Manifests:

```ts
import { checkEntryEndorsements } from 'ai-catalog-sdk';

const report = await checkEntryEndorsements(entryWithUrl, artifactBytes);

if (report.status === 'checked') {
  const passingManifests = report.manifests
    .filter(result => result.status === 'passed')
    .map(result => result.manifest);
}
```

For an entry with `url`, supply the artifact bytes obtained by your application as a `Uint8Array`. For an entry with `data`, call `checkEntryEndorsements(entryWithData)`; the SDK applies JCS canonicalization to `entry.data` when checking the declared digest. Signed manifests require the digest to be present.

The function checks the entry’s fields and declared artifact digest, then evaluates each selected Trust Manifest independently. `trustManifests` must be an array when present. A selected manifest with invalid field shapes or declarations, or an unusable signed payload, receives `invalid_manifest` without preventing the other selected manifests from being checked. Extension digest failures have their own [independent results](#check-entry-extensions). An `EntryEndorsementsCheckResult` with `report.status === 'checked'` can look like this:

```ts
{
  status: 'checked',
  manifests: [
    {
      manifest: {
        contributor: 'did:web:example.com',
        extensions: { 'example.com': true },
      },
      status: 'unsigned',
    },
  ],
}
```

The outer `report.status` of `checked` means the requested checks completed; it does not require a passing endorsement. `report.manifests` contains one result per attached manifest, in the same order, including repeated contributors. An entry without manifests produces an empty array.

In this example, `report.manifests[0].status` is `unsigned`, so the manifest is unsigned metadata. Manifests excluded by the contributor options receive `not_checked`.

If structural validation fails, the result has `report.status === 'invalid_entry'`:

```ts
{
  status: 'invalid_entry',
  error: parseError,
}
```

`parseError` is a `CatalogParseError`. Its `issues` identify the validation problems and their input paths.

When the entry declares a digest, the SDK checks it against the supplied artifact bytes for a URL entry or JCS-canonicalized `data` for an inline entry. These failures also return before manifest verification:

```ts
// The artifact bytes do not match the declared digest.
{ status: 'artifact_digest_mismatch' }

// The digest syntax or an implemented algorithm’s digest length is invalid.
{ status: 'invalid_digest' }

// The digest names an algorithm the SDK does not implement.
{
  status: 'digest_algorithm_not_implemented',
  algorithm: 'blake3',
}
```

### Interpret manifest results

In a `checkEntryEndorsements()` report, `passed` means all of the following hold:

- The selected signer profile authenticated the contributor.
- The signed subject’s `identifier` and `type` equal the entry’s values.
- `version` is absent from both the subject and entry, or present and equal in both.
- The subject’s `digest` matches the entry’s declared digest and the artifact’s content.
- The endorsement satisfies its time window with the configured tolerance.

The result's `isPublisherEndorsement` is true only when that contribution also satisfies the `did:web` Publisher Profile, which recognizes `urn:air:{publisher}:{name}[:{kind}]` identifiers. For example, the publisher for `urn:air:example.com:agent:billing` is exactly `did:web:example.com`. The SDK does not infer this relationship from an artifact URL or informational publisher metadata.

A passing assessor contribution, or a passing contribution for an entry outside the Publisher Profile's identifier syntax, has `isPublisherEndorsement: false`. That value means the SDK did not establish the profile-defined publisher relationship. Applications can require a passing publisher result, particular assessors, or their own combination of evidence by inspecting the report.

For example, a report with passing publisher and assessor contributions can look like this. `publisherManifest` and `assessorManifest` represent their captured manifest objects:

```ts
{
  status: 'checked',
  manifests: [
    {
      manifest: publisherManifest,
      status: 'passed',
      isPublisherEndorsement: true,
      extensionChecks: {},
    },
    {
      manifest: assessorManifest,
      status: 'passed',
      isPublisherEndorsement: false,
      extensionChecks: {},
    },
  ],
}
```

See [Check results](#entry-check-results) for the complete status reference.

### Check entry extensions

A contributor can endorse the value at `entry.extensions[key]` by including its digest at `manifest.subject.extensionDigests[key]` in the signed manifest. The digest covers the complete extension value.

Each `passed` manifest result includes `extensionChecks`, a map of extension keys to `ExtensionCheckResult` values. For example, a passing manifest result can look like this:

```ts
{
  manifest: {
    // ...
    subject: {
      // ...
      extensionDigests: {
        'https://ai-catalog.org/extensions/policy-urls': policyUrlsDigest,
      },
    },
  },
  status: 'passed',
  isPublisherEndorsement: true,
  extensionChecks: {
    'https://ai-catalog.org/extensions/policy-urls': {
      status: 'match',
    },
  },
}
```

For each key in `manifest.subject.extensionDigests`, the SDK checks `entry.extensions` using that exact key and records the result under the same key in `extensionChecks`. Entry extensions without a corresponding digest in that manifest have no result. If `subject.extensionDigests` is absent or empty, `extensionChecks` is empty.

A missing or mismatching extension does not change the manifest's `passed` status or invalidate another extension's match. Manifest results whose `status` is not `passed` have no `extensionChecks` field.

This example shows how to verify and read extension data. It uses the official Policy URLs extension, validates its structure with the SDK-provided `policyUrlsSchema`, and requires a publisher endorsement:

```ts
import {
  checkEntryEndorsements,
  endorsesExtension,
  extensionKeys,
} from 'ai-catalog-sdk';
import { policyUrlsSchema } from 'ai-catalog-sdk/zod';

const parsedPolicyUrls = policyUrlsSchema.safeParse(
  entryWithUrl.extensions?.[extensionKeys.policyUrls],
);
const report = await checkEntryEndorsements(entryWithUrl, artifactBytes);

if (parsedPolicyUrls.success && report.status === 'checked') {
  const policyUrlsEndorsements = report.manifests.filter(
    endorsesExtension(extensionKeys.policyUrls),
  );

  if (policyUrlsEndorsements.some(endorsement => endorsement.isPublisherEndorsement)) {
    console.log(parsedPolicyUrls.data);
  }
}
```

`endorsesExtension(key)` selects passing manifest results whose digest for that exact extension key matched.

| Extension status | Meaning |
| --- | --- |
| `match` | The entire JCS-canonicalized extension value matches this manifest's digest. |
| `mismatch` | The extension value does not match the declared digest. |
| `invalid_digest` | The digest string is malformed or has an invalid length for a known algorithm. |
| `algorithm_not_implemented` | The digest is well-formed, but its algorithm is unsupported. Includes `algorithm`. |
| `not_in_entry` | The manifest declares the key, but the entry's `extensions` has no own member with that key. JSON `null` is present and can match. |
| `invalid_value` | The extension value cannot satisfy JCS. Includes a diagnostic `error`. |

Malformed `extensionDigests` containers or non-string digest values produce `invalid_manifest`. A malformed digest string instead receives the per-extension `invalid_digest` result.

### Select contributors

Ordinary calls evaluate all contributors. Use `EntryEndorsementsCheckOptions` to limit which manifests are verified:

```ts
const report = await checkEntryEndorsements(entryWithUrl, artifactBytes, {
  contributors: ['did:web:assessor.example'],
  alwaysCheckPublisherManifests: true,
});
```

| Options | Manifests to verify |
| --- | --- |
| `contributors` omitted | All manifests. |
| `contributors: []` | None. |
| `contributors: [contributor]` | Every exact, case-sensitive contributor match. |
| `contributors: [], alwaysCheckPublisherManifests: true` | Publisher manifests only. |
| `contributors: [contributor], alwaysCheckPublisherManifests: true` | Listed contributors plus publisher manifests. |

`alwaysCheckPublisherManifests: true` adds publisher manifests to the selection. False or omission leaves the contributor selection unchanged; it does not exclude a publisher already selected. Publisher selection includes unsigned manifests attributed to that contributor, which receive `unsigned`.

Publisher-only selection does not require such a manifest to exist: when none match, every attached manifest receives `not_checked`. If the SDK cannot derive a publisher identity from the entry identifier, the option adds no manifests to the contributor selection.

## Check an entry endorsement with a supplied key

`checkEntryEndorsementWithKey()` checks one explicit manifest against an entry and its artifact representation using your application's verification key:

```ts
import { checkEntryEndorsementWithKey } from 'ai-catalog-sdk';

const resultForEntryWithUrl = await checkEntryEndorsementWithKey(
  entryWithUrl,
  artifactBytes,
  manifest,
  { publicKey, expectedAlgorithm: 'ES256' },
);

const resultForEntryWithData = await checkEntryEndorsementWithKey(
  entryWithData,
  manifest,
  { publicKey, expectedAlgorithm: 'ES256' },
);
```

The manifest need not already be attached to the entry. The function validates the entry’s field shapes while ignoring its attached `trustManifests`. It then checks the entry’s declared artifact digest, followed by the supplied manifest’s field shapes, declarations and subject correspondence, signature, and time window. See the shared [check results](#entry-check-results) for statuses and precedence.

A `passed` result means those checks passed under the caller-selected key. It also includes the same independent [`extensionChecks`](#check-entry-extensions) as `checkEntryEndorsements()`. A `not_yet_valid` or `expired` result means the preceding declaration, signature, and binding checks passed.

This utility performs no network requests. The caller is responsible for selecting and applying the signer profile and authenticating and authorizing the supplied key. It accepts the same [`nowMs` and `clockToleranceMs` controls](#network-and-time-controls) as `checkEntryEndorsements()`. Invalid call shapes or options and unexpected runtime failures reject, as with that operation.

## Entry check results

`checkEntryEndorsements()` returns entry-precheck failures directly, or a `checked` report containing the individual results in `manifests`. After the entry prechecks pass, a failure result for one manifest does not stop `checkEntryEndorsements()` from checking the other selected manifests.

In a `checked` report, `report.manifests[i].manifest` has type `JsonValue` for `invalid_manifest` and `not_checked`, and type `TrustManifest` for all other manifest statuses.

For a single explicit manifest, `checkEntryEndorsementWithKey()` returns one result directly.

The table below describes each status and shows where it appears in each function’s return value. Each pair gives the field for `checkEntryEndorsements()` first and for `checkEntryEndorsementWithKey()` second. `—` means that function does not return the status. Rows follow failure precedence within the applicable checks.

| Status | Result fields | Description |
| --- | --- | --- |
| `invalid_entry` | `status` / `status` | Entry fields have invalid shapes, or inline data cannot satisfy JCS for the declared digest. `error` is a `CatalogParseError` with path-specific `issues`. |
| `invalid_digest` | `status` / `status` | The entry’s declared artifact digest has invalid syntax or an incorrect length for an implemented algorithm. |
| `digest_algorithm_not_implemented` | `status` / `status` | The entry’s artifact digest names an algorithm the SDK does not implement. Includes `algorithm`. |
| `artifact_digest_mismatch` | `status` / `status` | The supplied artifact bytes, or JCS-canonicalized inline data, do not match the entry’s declared digest. |
| `not_checked` | `manifests[i].status` / — | The contributor options excluded this manifest. This is a selection outcome. |
| `invalid_manifest` | `manifests[i].status` / `status` | The manifest or one of its fields has the wrong type, its metadata, required content, or subject/entry correspondence is invalid, or its signed payload cannot satisfy JCS. `error` is a `CatalogValidationError` with path-specific `issues`. |
| `unsigned` | `manifests[i].status` / `status` | The manifest has no `signature` of its own to verify. |
| `profile_not_implemented` | `manifests[i].status` / — | The selected signer profile is not implemented. Includes `profile`; no fallback profile is tried. |
| `invalid_jws` | `manifests[i].status` / `status` | The JWS is malformed or violates its required representation or common headers. |
| `algorithm_mismatch` | `manifests[i].status` / `status` | The protected `alg` differs from the expected algorithm. Includes the claimed `algorithm`. |
| `jws_feature_not_implemented` | `manifests[i].status` / `status` | A well-formed critical JWS extension is unsupported. |
| `profile_check_failed` | `manifests[i].status` / — | The manifest or JWS does not satisfy the supported signer profile. `error` explains the failure. |
| `issuer_check_failed` | `manifests[i].status` / — | DID resolution, DID document validation, or key authorization failed. `error` explains the failure. |
| `invalid_signature` | `manifests[i].status` / `status` | The signature does not verify under the selected key. |
| `not_yet_valid` | `manifests[i].status` / `status` | Issuance is later than the evaluation time plus tolerance. The preceding checks passed. |
| `expired` | `manifests[i].status` / `status` | The evaluation time has reached expiration plus tolerance. The preceding checks passed. |
| `passed` | `manifests[i].status` / `status` | The manifest passed the preceding checks. Results in [`extensionChecks`](#check-entry-extensions) do not affect this status. |
| `checked` | `status` / — | The entry report completed, and `manifests` contains its individual outcomes. This can include no passing contributions or no manifests. |

`checkEntryEndorsements()` selects and applies the supported signer profile and authenticates and authorizes the verification key. With `checkEntryEndorsementWithKey()`, the caller selects and applies the signer profile and authenticates and authorizes the supplied key. Neither establishes claim accuracy, publisher reputation, attestation validity, or artifact safety. These operations do not authenticate the surrounding catalog or validate the artifact’s format-specific schema.

## Network and time controls

`checkCatalogEndorsement()` and `checkEntryEndorsements()` support the [`did-web-v1` Signer Profile](https://github.com/Agent-Card/ai-catalog/blob/4940f32f38142ca83327b4b0700477d172e29fa5/specification/ai-catalog.md#the-did-web-signer-profile) for root `did:web` signers using ES256. The SDK resolves the signer's current DID document and checks that the signing key is authorized for assertions. Both functions accept DID-resolution controls; for example, configure entry checks with:

```ts
const report = await checkEntryEndorsements(entryWithUrl, artifactBytes, {
  resolutionTimeoutMs: 60_000,
  maxResponseBytes: 16 * 1024 * 1024,
  clockToleranceMs: 60_000,
  signal: abortController.signal,
});
```

`resolutionTimeoutMs` sets the deadline for each DID resolution, covering DNS, redirects, and reading and parsing the response; it defaults to 60,000 ms. The decoded body limit defaults to 16 MiB. A resolution timeout or size failure becomes `issuer_check_failed` for the catalog or affected manifest.

Calls do not share a DID cache. Within a `checkEntryEndorsements()` invocation, selected manifests sharing a signer reuse one DID resolution. The number of selected contributors therefore affects total latency. Use `signal` to cancel the entire operation or impose an overall deadline.

Requests use HTTPS. In Node.js, the SDK rejects private-network destinations, including after redirects; browser network policies can permit private-network access.

When the application-wide [`requirePublicAccessHeaders` setting](../README.md#configure-portable-network-access) is enabled, the SDK requires DID responses to include headers declaring public browser access. Missing required headers produce `issuer_check_failed` for the catalog or affected manifest.

All catalog and entry endorsement operations accept `nowMs`, an optional safe integer UTC epoch time in milliseconds used to evaluate the time window. When omitted, the SDK samples the machine's UTC clock near completion; `checkEntryEndorsements()` applies the same instant to all selected endorsements. `clockToleranceMs` defaults to 60,000 and accepts non-negative safe integer milliseconds, including zero. Issuance beyond the tolerance produces `not_yet_valid`; reaching expiration plus tolerance produces `expired`. Tolerance does not repair an expiration that is at or before issuance. `issuedAt` is an authenticated assertion by the signer, not an independently trusted timestamp.

Inputs are captured before asynchronous work. Later caller mutations do not change what an invocation checks. Returned manifests are the captured values. Expected verification failures return results; invalid call shapes or options, explicit cancellation, and unexpected cryptographic or runtime failures reject. Diagnostic `Error` objects can carry causes, but their message text is not a stable classification API. Branch on result discriminators.

## Check signatures with a supplied key

`checkCatalogSignature()` and `checkTrustManifestSignature()` verify a detached compact JWS with one caller-selected public key and expected algorithm:

```ts
import {
  checkCatalogSignature,
  checkTrustManifestSignature,
} from 'ai-catalog-sdk';

const catalogResult = await checkCatalogSignature(catalog, {
  publicKey,
  expectedAlgorithm: 'ES256',
});

const manifestResult = await checkTrustManifestSignature(manifest, {
  publicKey,
  expectedAlgorithm: 'ES256',
});
```

They share `SignatureCheckOptions` and `SignatureCheckResult`. The SDK implements the exact algorithm token `ES256`; supply a public P-256 `CryptoKey` usable for verification.

A `valid` result establishes only that the supplied key verifies the captured payload. It does not authenticate the claimed contributor or catalog operator, enforce issuance or expiration, check artifact binding, or establish trust. Header fields do not select a key or trigger network requests.

The JWS must use canonical, unpadded base64url segments and a valid UTF-8 protected header. The required `typ` is exactly `ai-catalog+jws` for catalogs or `ai-catalog-trust-manifest+jws` for manifests. Any protected `b64` is forbidden. The expected algorithm is trusted caller input; the unverified `alg` is compared against it and never selects an algorithm.

| Signature status | Meaning |
| --- | --- |
| `valid` | The supplied key verifies the signature over the captured payload. |
| `unsigned` | The containing catalog or manifest has no `signature` of its own to verify. |
| `invalid_jws` | The JWS is malformed or violates its required representation or headers. |
| `algorithm_mismatch` | The protected `alg` differs from the caller's expectation. Includes the claimed algorithm for diagnostics. |
| `jws_feature_not_implemented` | A well-formed critical extension is unsupported. |
| `invalid_signature` | The signature representation or cryptographic check failed. |

These functions validate the materialized JSON value without performing catalog or manifest schema validation. Wrong runtime argument types, incompatible keys, and malformed programmatic inputs reject with `TypeError`; resource limits reject with `RangeError`. Unexpected backend failures reject rather than becoming verification results.

## Check a digest

`checkDigest(value, expectedDigest)` compares exact bytes or a JCS-canonicalized JSON value with an AI Catalog digest:

```ts
import { checkDigest } from 'ai-catalog-sdk';

const result = await checkDigest(
  artifactBytes, // or entry.data for an inline artifact
  'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
);

if (result.status !== 'match') {
  // Do not use this content as the declared artifact.
}
```

Pass retrieved bytes for a URL artifact and `entry.data` for an inline artifact. `Uint8Array` and `Buffer` inputs are hashed as their exact byte range. Other JSON values are JCS-canonicalized before hashing. Strings are JSON string values, including their JSON quotes and escapes; to check raw text bytes, encode them with `TextEncoder` first.

The result statuses have deliberately narrow meanings:

| Status | Meaning |
| --- | --- |
| `match` | The supplied bytes or JCS-canonicalized JSON value match the declared digest. |
| `mismatch` | The digest is implemented and well-formed, but the supplied bytes or JCS-canonicalized JSON value do not match. |
| `invalid_digest` | The declaration is malformed, or a known algorithm has an invalid output length. |
| `algorithm_not_implemented` | The declaration is syntactically valid, but the SDK does not implement its exact algorithm token. |

The SDK currently implements the exact, case-sensitive `sha256`, `sha384`, and `sha512` tokens with 64, 96, and 128 lowercase hexadecimal characters, respectively. This is an SDK capability boundary, not a claim that other algorithms are forbidden or insecure. If the runtime cannot execute a registered implementation, the function rejects with `DigestAlgorithmUnavailableError` and preserves the underlying error as `cause`.

`Buffer` values and `Uint8Array` subviews are accepted. Shared or detached backing buffers are rejected because they cannot provide a stable byte view for the check. The function rejects with `TypeError` for wrong JavaScript argument types, shared or detached byte views, and JSON values that cannot satisfy JCS. JSON values beyond the SDK's node or nesting-depth limits produce a rejection with `RangeError`.

A `match` result establishes only that the supplied bytes or JCS-canonicalized JSON value match a declared digest. It does not establish who made the declaration, whether the digest is authoritative, or whether the content is trustworthy.

## Create a digest

`createDigest(value, algorithm?)` computes an artifact digest in `algorithm:lowercase-hex` form. The algorithm defaults to `sha256`; `sha384` and `sha512` are also supported:

```ts
import { createDigest } from 'ai-catalog-sdk';

const artifactDigest = await createDigest(artifactBytes);
const inlineDigest = await createDigest(entry.data);
const sha384Digest = await createDigest(artifactBytes, 'sha384');
```

A `Uint8Array` or `Buffer` is hashed as its exact byte range. Other logical JSON values are JCS-canonicalized before hashing. Strings are JSON string values, including their JSON quotes and escapes; ordinary arrays are JSON arrays. To hash text as raw bytes, encode it with `TextEncoder` first.

## Sign a Trust Manifest

`signTrustManifest()` prepares the payload, calls your signer, and returns a completed `SignedTrustManifest`. Use `subjectSource` to derive the subject from an entry and endorse selected extensions.

This example creates a signed endorsement of an Agent Plugin archive and its policy URLs. It assumes `artifactBytes` contains the archive bytes and `privateKey` is your signing key. The signing callback uses the separately installed `jose` package:

```ts
import { CompactSign } from 'jose';
import { createDigest, extensionKeys, mediaTypes, signTrustManifest } from 'ai-catalog-sdk';

const entry = {
  identifier: 'urn:air:example.com:agent:example-plugin',
  type: mediaTypes.agentPluginZip,
  url: 'https://example.com/example-agent-plugin.zip',
  digest: await createDigest(artifactBytes),
  extensions: {
    [extensionKeys.policyUrls]: {
      privacyPolicyUrl: 'https://example.com/privacy',
      termsOfServiceUrl: 'https://example.com/terms',
    },
  },
};

const manifest = await signTrustManifest(
  {
    contributor: 'did:web:example.com',
    subjectSource: { entry, extensionKeys: [extensionKeys.policyUrls] },
  },
  ({ payload, typ }) => new CompactSign(payload)
    .setProtectedHeader({ alg: 'ES256', typ, kid: 'did:web:example.com#release-key' })
    .sign(privateKey),
);
```

With `subjectSource`, the helper copies the entry's `identifier`, `type`, declared artifact `digest`, and a present `version` into `subject`. For each exact key in `extensionKeys`, it adds a SHA-256 digest of the complete JCS-canonicalized `entry.extensions[key]` value to `subject.extensionDigests`. Omitting `extensionKeys` or supplying `[]` endorses no extensions and produces no `extensionDigests` map. A selected key missing from the entry rejects with `TypeError` before the signing callback runs.

The entry must already declare an artifact digest; the helper does not retrieve or hash the artifact, modify the entry, or attach the result to it. `subjectSource` is replaced by the derived `subject` in the signed payload and returned manifest. The contributor can be an assessor or any other signer, independent of the entry's publisher.

The callback receives `{ payload, typ }`, where `payload` contains the exact canonical UTF-8 bytes and `typ` is `ai-catalog-trust-manifest+jws`.

For a separately distributed manifest or a subject containing additional fields, supply the subject explicitly:

```ts
const manifest = await signTrustManifest(
  { contributor, subject, attestations },
  createJws,
  { profile, issuedAt, expiresAt },
);
```

Supply exactly one of `subject` and `subjectSource`. To endorse extensions with an explicit `subject`, supply their digests in `subject.extensionDigests`.

Both forms accept an optional third `signatureMetadata` argument supplying `profile`, `issuedAt`, and `expiresAt` for `manifest.signature`. An omitted `profile` defaults to `did-web-v1`; an omitted `issuedAt` uses the current time, captured before the callback. `expiresAt` is absent unless supplied. The helper sets `signer` to `contributor`.

The callback may return any of these JWS representations, synchronously or through a promise:

| Callback result | Handling |
| --- | --- |
| Ordinary compact JWS string (`protected.payload.signature`) | Checks that the embedded payload matches and removes it. |
| Detached compact JWS string (`protected..signature`) | Retains the detached form. The callback is responsible for signing the supplied payload. |
| Flattened JWS object (`{ protected, payload, signature }`) | Checks the embedded payload and constructs detached compact JWS. |

These are standard JWS representations. The helper rejects unprotected headers, checks the required protected `typ` and `alg`, forbids `alg: 'none'` and any `b64`, and preserves the captured manifest contents. It does not verify the callback's cryptographic signature or authenticate the chosen key. The callback is responsible for selecting the correct algorithm, headers, and signing key for the requested profile.

## Create signature payloads

`createCatalogSignaturePayload(catalog)` and `createTrustManifestSignaturePayload(manifest)` return the exact RFC 8785 JCS UTF-8 payload bytes for their containing object:

```ts
import {
  createCatalogSignaturePayload,
  createTrustManifestSignaturePayload,
} from 'ai-catalog-sdk';

const catalogPayload = createCatalogSignaturePayload(catalog);
const manifestPayload = createTrustManifestSignaturePayload(manifest);
```

Each helper omits only the immediate `signature.jws` and immediate `additionalSignatures`. Signature metadata, unknown fields, extensions, and nested members with those names remain covered. A catalog payload includes complete nested manifest signatures. Inputs can contain a complete signature or pre-signing metadata without `jws`; the helpers do not mutate them.

The helpers accept plain JSON objects and do not perform schema validation. Their output is the JWS payload, not a complete signing input or base64url-encoded text. They do not select keys or algorithms, fetch content, enforce time windows, or establish trust.

## Canonicalize a logical JSON value

`canonicalizeJsonValueToBytes(value)` produces fresh RFC 8785 JCS UTF-8 bytes from a materialized JSON value:

```ts
import { canonicalizeJsonValueToBytes } from 'ai-catalog-sdk';

const bytes = canonicalizeJsonValueToBytes({ b: 2, a: 1 });
// UTF-8 bytes for {"a":1,"b":2}
```

Property names are sorted by UTF-16 code units, array order and Unicode normalization are preserved, and numbers use JCS's ECMAScript representation. Strings are canonicalized as JSON string values; parse JSON source text before passing it.

Inputs must contain plain JSON objects, arrays, and primitives. Non-finite numbers, lone Unicode surrogates, noncharacters, cycles, sparse or decorated arrays, accessors, exotic objects, and other non-JSON values throw `TypeError`. Fixed node or nesting-depth limits produce `RangeError`. Canonicalization uses accepted own data properties without invoking inherited `toJSON` hooks or overridden array methods.

## Validation diagnostics

`CatalogParseError` and `CatalogValidationError` contain `CatalogIssue` objects in their `issues` arrays. The table below describes the values of `error.issues[i].code`, including for validation errors attached to verification results. These codes are distinct from verification result statuses.

| Code | Meaning |
| --- | --- |
| `invalid_json` | Catalog text could not be decoded as JSON. |
| `invalid_json_value` | A value violates the required JSON or I-JSON representation. |
| `invalid_type` | A required value is missing or has the wrong JSON type. |
| `invalid_value` | A value violates a format, range, or allowed representation. |
| `unsupported_spec_version` | A well-formed catalog version declares an unsupported major. |
| `duplicate_entry` | Catalog entries violate identifier/version uniqueness. |
| `inconsistent_value` | Related declarations disagree, such as a Trust Manifest subject and its containing entry. |
| `resource_limit` | Input exceeds an SDK node or nesting limit. |
| `diagnostics_truncated` | Additional validation issues were omitted after the reporting limit was reached. |

Codes may be added in future releases. Keep a fallback for unknown codes, and do not depend on issue order or a lower-level `cause` for classification.
