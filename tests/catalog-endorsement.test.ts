import { Buffer } from 'node:buffer';
import { generateKeyPairSync, sign } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  CatalogParseError,
  CatalogValidationError,
  configure,
  loadCatalogFromEntry,
  parseCatalogJson,
  type AICatalog,
  type JsonValue,
  type Signature,
  type TrustManifest,
} from '../src/index.js';
import { resolveDidWeb } from '../src/internal/did-web.js';
import { IssuerCheckError } from '../src/internal/publisher-profile.js';
import {
  checkCatalogEndorsement,
  checkCatalogEndorsementWithKey,
  createCatalogSignaturePayload,
  createTrustManifestSignaturePayload,
  type CatalogEndorsementCheckOptions,
  type CatalogEndorsementWithKeyCheckOptions,
} from '../src/verification.js';

vi.mock('../src/internal/did-web.js', () => ({ resolveDidWeb: vi.fn() }));

const signer = 'did:web:catalog.example';
const trustedKeys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const otherKeys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const publicKey = trustedKeys.publicKey.toCryptoKey(
  { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'],
);
const nowMs = Date.parse('2026-12-01T12:00:00Z');
const resolver = vi.mocked(resolveDidWeb);
type SignedCatalog = AICatalog & { signature: Signature };

function catalogFor(fields: Partial<AICatalog> = {}): AICatalog {
  return {
    specVersion: '0.9',
    host: { displayName: 'Example Catalog', identifier: signer },
    entries: [],
    ...fields,
  };
}

function detachedJws(
  payload: Uint8Array,
  header: Record<string, unknown>,
  privateKey = trustedKeys.privateKey,
): string {
  const protectedSegment = Buffer.from(JSON.stringify(header)).toString('base64url');
  const payloadSegment = Buffer.from(payload).toString('base64url');
  const signatureSegment = sign(
    'sha256', Buffer.from(`${protectedSegment}.${payloadSegment}`),
    { key: privateKey, dsaEncoding: 'ieee-p1363' },
  ).toString('base64url');
  return `${protectedSegment}..${signatureSegment}`;
}

function signCatalog(
  catalog = catalogFor(),
  metadata: Partial<Signature> = {},
  header: Record<string, unknown> = {},
  privateKey = trustedKeys.privateKey,
): SignedCatalog {
  const signature = {
    signer,
    profile: 'did-web-v1',
    issuedAt: '2026-12-01T00:00:00Z',
    ...catalog.signature,
    ...metadata,
    jws: '',
  };
  const input = { ...catalog, signature };
  return {
    ...input,
    signature: {
      ...signature,
      jws: detachedJws(createCatalogSignaturePayload(input), {
        alg: 'ES256', typ: 'ai-catalog+jws', kid: `${signature.signer}#key1`, ...header,
      }, privateKey),
    },
  };
}

function documentFor() {
  return {
    id: signer,
    verificationMethod: [{
      id: `${signer}#key1`,
      controller: signer,
      type: 'JsonWebKey2020',
      publicKeyJwk: trustedKeys.publicKey.export({ format: 'jwk' }),
    }],
    assertionMethod: [`${signer}#key1`],
  };
}

function keyOptions(): CatalogEndorsementWithKeyCheckOptions {
  return { publicKey, expectedAlgorithm: 'ES256', nowMs, clockToleranceMs: 0 };
}

beforeEach(() => {
  resolver.mockReset();
  resolver.mockResolvedValue(documentFor());
});

afterEach(() => {
  configure({ requirePublicAccessHeaders: false });
  vi.restoreAllMocks();
});

describe.each([
  {
    name: 'checkCatalogEndorsement',
    check: (catalog: AICatalog) => checkCatalogEndorsement(catalog, { nowMs, clockToleranceMs: 0 }),
  },
  {
    name: 'checkCatalogEndorsementWithKey',
    check: (catalog: AICatalog) => checkCatalogEndorsementWithKey(catalog, keyOptions()),
  },
])('$name common catalog checks', ({ check }) => {
  it('does not attribute an unsigned catalog with a matching operator', async () => {
    await expect(check(catalogFor())).resolves.toEqual({ status: 'unsigned' });
    expect(resolver).not.toHaveBeenCalled();
  });

  it('returns structural diagnostics for malformed signature fields', async () => {
    const signed = signCatalog();
    const catalog = {
      ...signed, signature: { ...signed.signature, issuedAt: 42 },
    } as unknown as AICatalog;
    const result = await check(catalog);
    expect(result).toMatchObject({ status: 'invalid_catalog', error: expect.any(CatalogParseError) });
    if (result.status !== 'invalid_catalog') throw new Error('Expected invalid catalog');
    expect(result.error.issues).toContainEqual(expect.objectContaining({ path: ['signature', 'issuedAt'] }));
    expect(resolver).not.toHaveBeenCalled();
  });

  it('still validates nested manifest field shapes without treating them as independent endorsements', async () => {
    const catalog = signCatalog(catalogFor({
      entries: [{
        identifier: 'inline', type: 'application/json', data: null,
        trustManifests: [{
          contributor: 'did:web:nested.example',
          signature: { signer, profile: 'did-web-v1', issuedAt: 42, jws: 'nested' },
        }],
      }],
    } as unknown as AICatalog));
    const result = await check(catalog);
    expect(result).toMatchObject({ status: 'invalid_catalog', error: expect.any(CatalogParseError) });
    if (result.status !== 'invalid_catalog') throw new Error('Expected invalid catalog');
    expect(result.error.issues).toContainEqual(expect.objectContaining({
      path: ['entries', 0, 'trustManifests', 0, 'signature', 'issuedAt'],
    }));
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each([
    { metadata: { signer: 'relative-signer' }, field: 'signer' },
    { metadata: { profile: '' }, field: 'profile' },
    { metadata: { issuedAt: 'not-a-timestamp' }, field: 'issuedAt' },
    { metadata: { expiresAt: '2026-12-01T00:00:00Z' }, field: 'expiresAt' },
  ])('returns focused root declaration diagnostics for $field', async ({ metadata, field }) => {
    const result = await check(signCatalog(catalogFor(), metadata));
    expect(result).toMatchObject({ status: 'invalid_catalog', error: expect.any(CatalogValidationError) });
    if (result.status !== 'invalid_catalog') throw new Error('Expected invalid catalog');
    expect(result.error.issues).toContainEqual(expect.objectContaining({ path: ['signature', field] }));
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each([
    { header: { typ: 'ai-catalog-trust-manifest+jws' }, result: { status: 'invalid_jws' } },
    { header: { alg: 'ES384' }, result: { status: 'algorithm_mismatch', algorithm: 'ES384' } },
    { header: { crit: ['future'], future: true }, result: { status: 'jws_feature_not_implemented' } },
  ])('preserves the common signature result $result.status', async ({ header, result }) => {
    await expect(check(signCatalog(catalogFor(), {}, header))).resolves.toEqual(result);
    expect(resolver).not.toHaveBeenCalled();
  });

  it('reports JCS errors in covered data as catalog declaration diagnostics', async () => {
    const catalog = signCatalog(catalogFor({
      entries: [{ identifier: 'inline', type: 'application/json', data: { additionalSignatures: 'covered' } }],
    }));
    const entry = catalog.entries[0];
    if (!entry || !('data' in entry)) throw new Error('Expected inline entry');
    entry.data = { additionalSignatures: '\ud800' };
    const result = await check(catalog);
    expect(result).toMatchObject({ status: 'invalid_catalog', error: expect.any(CatalogValidationError) });
    if (result.status !== 'invalid_catalog') throw new Error('Expected invalid catalog');
    expect(result.error.issues).toContainEqual(expect.objectContaining({
      path: ['entries', 0, 'data', 'additionalSignatures'],
    }));
    expect(resolver).not.toHaveBeenCalled();
  });

  it('scopes JCS eligibility to a present signed payload and excludes root additionalSignatures', async () => {
    const unsigned = catalogFor({ extensions: { 'example.com': '\ud800' } });
    await expect(check(unsigned)).resolves.toEqual({ status: 'unsigned' });
    const signed = signCatalog();
    signed.additionalSignatures = '\ud800';
    await expect(check(signed)).resolves.toEqual({ status: 'passed' });
  });

  it('retains unknown fields and complete nested catalog data in the authenticated snapshot', async () => {
    const input = {
      ...catalogFor(),
      future: { retained: true },
      host: { displayName: 'Example Catalog', identifier: signer, future: 'host-data' },
      entries: [{
        identifier: 'child', type: 'application/ai-catalog+json',
        data: {
          specVersion: '0.9', entries: [],
          signature: { jws: 'nested-child-signature' },
          additionalSignatures: { retained: true },
        },
        future: { retained: true },
      }],
    };
    const catalog = signCatalog(input);
    const parsed = parseCatalogJson(JSON.stringify(catalog));
    expect(parsed).toEqual(catalog);
    await expect(check(parsed)).resolves.toEqual({ status: 'passed' });
    const mutations = [
      { ...parsed, future: { retained: false } },
      { ...parsed, host: { ...parsed.host, future: 'changed' } },
      { ...parsed, entries: [{ ...parsed.entries[0], future: { retained: false } }] },
      { ...parsed, entries: [{ ...parsed.entries[0], data: { specVersion: '0.9', entries: [] } }] },
    ];
    for (const changed of mutations) {
      await expect(check(changed as AICatalog)).resolves.toEqual({ status: 'invalid_signature' });
    }
  });

  it.each(['invalid_signature', 'expired'] as const)(
    'covers nested manifests as data without independently returning their %s result',
    async (nestedStatus) => {
      const contributor = 'did:web:nested.example';
      const manifest: TrustManifest = {
        contributor,
        subject: { identifier: 'different-subject', type: 'application/json', digest: `sha256:${'0'.repeat(64)}` },
        signature: {
          signer: contributor, profile: 'did-web-v1', issuedAt: '2020-01-01T00:00:00Z',
          ...(nestedStatus === 'expired' ? { expiresAt: '2021-01-01T00:00:00Z' } : {}),
          jws: '',
        },
      };
      if (!manifest.signature) throw new Error('Expected nested signature');
      manifest.signature.jws = detachedJws(createTrustManifestSignaturePayload(manifest), {
        alg: 'ES256', typ: 'ai-catalog-trust-manifest+jws', kid: `${contributor}#key1`,
      }, nestedStatus === 'invalid_signature' ? otherKeys.privateKey : trustedKeys.privateKey);
      const catalog = signCatalog(catalogFor({
        entries: [{ identifier: 'entry', type: 'application/json', data: null, trustManifests: [manifest] }],
      }));
      await expect(check(catalog)).resolves.toEqual({ status: 'passed' });
      expect(resolver.mock.calls.every(([identity]) => identity === signer)).toBe(true);
      manifest.signature.jws = 'changed-nested-signature';
      await expect(check(catalog)).resolves.toEqual({ status: 'invalid_signature' });
    },
  );
});

describe('checkCatalogEndorsement', () => {
  it('authenticates the current assertion key and exact decoded operator identifier', async () => {
    const catalog = signCatalog();
    const json = JSON.stringify(catalog).replace(
      `"identifier":"${signer}"`, '"identifier":"did:web:\\u0063atalog.example"',
    );
    expect(json).not.toBe(JSON.stringify(catalog));
    await expect(checkCatalogEndorsement(parseCatalogJson(json), { nowMs })).resolves.toEqual({ status: 'passed' });
    expect(resolver).toHaveBeenCalledExactlyOnceWith(signer, {
      requirePublicAccessHeaders: false,
      resolutionTimeoutMs: 60_000,
      maxResponseBytes: 16 * 1024 * 1024,
    });
  });

  it.each([
    { catalog: { specVersion: '0.9', entries: [] }, status: 'operator_identifier_missing' },
    { catalog: catalogFor({ host: { displayName: 'Unspecified operator' } }), status: 'operator_identifier_missing' },
    { catalog: catalogFor({ host: { displayName: 'Other operator', identifier: 'did:web:other.example' } }), status: 'operator_mismatch' },
    { catalog: catalogFor({ host: { displayName: 'Different case', identifier: 'did:web:Catalog.example' } }), status: 'operator_mismatch' },
    { catalog: catalogFor({ host: { displayName: 'Encoded domain', identifier: 'did:web:%63atalog.example' } }), status: 'operator_mismatch' },
    { catalog: catalogFor({ host: { displayName: 'Empty identifier', identifier: '' } }), status: 'operator_mismatch' },
  ])('returns $status for an authenticated, current catalog: $catalog.host', async ({ catalog, status }) => {
    await expect(checkCatalogEndorsement(signCatalog(catalog), { nowMs })).resolves.toEqual({ status });
    expect(resolver).toHaveBeenCalledTimes(1);
  });

  it.each([
    { label: 'absent', catalog: { specVersion: '0.9', entries: [] } },
    { label: 'mismatching', catalog: catalogFor({ host: { displayName: 'Other', identifier: 'did:web:other.example' } }) },
  ])('never reports an operator status for $label operator data before crypto, time, and authentication pass', async ({ catalog }) => {
    const expired = signCatalog(catalog, { expiresAt: '2026-12-01T01:00:00Z' });
    await expect(checkCatalogEndorsement(expired, { nowMs, clockToleranceMs: 0 })).resolves.toEqual({ status: 'expired' });
    const future = signCatalog(catalog, { issuedAt: '2027-01-01T00:00:00Z' });
    await expect(checkCatalogEndorsement(future, { nowMs, clockToleranceMs: 0 })).resolves.toEqual({ status: 'not_yet_valid' });
    const badSignature = signCatalog(catalog, { expiresAt: '2026-12-01T01:00:00Z' }, {}, otherKeys.privateKey);
    await expect(checkCatalogEndorsement(badSignature, { nowMs })).resolves.toEqual({ status: 'invalid_signature' });
    resolver.mockResolvedValue({ ...documentFor(), assertionMethod: [] });
    await expect(checkCatalogEndorsement(expired, { nowMs })).resolves.toMatchObject({
      status: 'issuer_check_failed', error: expect.any(IssuerCheckError),
    });
  });

  it('uses the current DID document on each call and rejects a removed assertion authorization', async () => {
    const catalog = signCatalog();
    await expect(checkCatalogEndorsement(catalog, { nowMs })).resolves.toEqual({ status: 'passed' });
    resolver.mockResolvedValue({ ...documentFor(), assertionMethod: [] });
    await expect(checkCatalogEndorsement(catalog, { nowMs })).resolves.toMatchObject({
      status: 'issuer_check_failed', error: expect.any(IssuerCheckError),
    });
    expect(resolver).toHaveBeenCalledTimes(2);
  });

  it('accepts an unchanged catalog loaded with an independent mirror URL context', async () => {
    const snapshot = signCatalog();
    for (const baseUrl of ['https://origin.example/catalog.json', 'https://mirror.example/catalog.json']) {
      const loaded = await loadCatalogFromEntry({
        identifier: 'catalog', type: 'application/ai-catalog+json', data: snapshot as unknown as JsonValue,
      }, { baseUrl });
      expect(loaded).toMatchObject({ status: 'found', url: baseUrl });
      if (loaded.status !== 'found') throw new Error('Expected loaded catalog');
      await expect(checkCatalogEndorsement(loaded.catalog, { nowMs })).resolves.toEqual({ status: 'passed' });
    }
    expect(resolver.mock.calls.map(([identity]) => identity)).toEqual([signer, signer]);
  });

  it('returns the unsupported profile identifier without resolving a DID', async () => {
    const profile = 'https://example.com/profiles/custom-v1';
    await expect(checkCatalogEndorsement(signCatalog(catalogFor(), { profile }), { nowMs })).resolves.toEqual({
      status: 'profile_not_implemented', profile,
    });
    expect(resolver).not.toHaveBeenCalled();
  });

  it('returns a profile diagnostic for a key belonging to another DID before resolution', async () => {
    await expect(checkCatalogEndorsement(signCatalog(catalogFor(), {}, {
      kid: 'did:web:other.example#key1',
    }), { nowMs })).resolves.toMatchObject({ status: 'profile_check_failed', error: expect.any(Error) });
    expect(resolver).not.toHaveBeenCalled();
  });

  it('preserves expected resolution errors and their causes', async () => {
    const cause = new Error('DNS unavailable');
    const error = new IssuerCheckError('Resolution failed', { cause });
    resolver.mockRejectedValue(error);
    const result = await checkCatalogEndorsement(signCatalog(), { nowMs });
    expect(result).toEqual({ status: 'issuer_check_failed', error });
    if (result.status !== 'issuer_check_failed') throw new Error('Expected issuer failure');
    expect(result.error).toBe(error);
    expect(result.error.cause).toBe(cause);
  });

  it('rejects unexpected resolver failures', async () => {
    const error = new Error('Resolver backend failed');
    resolver.mockRejectedValue(error);
    await expect(checkCatalogEndorsement(signCatalog(), { nowMs })).rejects.toBe(error);
  });

  it('rejects unexpected key-import failures instead of reporting an issuer or operator status', async () => {
    const error = new Error('Key import backend failed');
    vi.spyOn(crypto.subtle, 'importKey').mockRejectedValueOnce(error);
    await expect(checkCatalogEndorsement(signCatalog(), { nowMs })).rejects.toBe(error);
  });

  it('captures the catalog, time and network options, signal, and SDK policy before yielding', async () => {
    configure({ requirePublicAccessHeaders: true });
    const controller = new AbortController();
    const options = {
      nowMs, clockToleranceMs: 60_000, signal: controller.signal,
      resolutionTimeoutMs: 123_456, maxResponseBytes: 789_012,
    };
    const catalog = signCatalog(catalogFor({
      entries: [{ identifier: 'inline', type: 'application/json', data: { retained: true } }],
    }), { issuedAt: '2026-12-01T12:00:30Z' });
    const pending = checkCatalogEndorsement(catalog, options);
    if (!catalog.host) throw new Error('Expected host');
    catalog.host.identifier = 'did:web:changed.example';
    catalog.signature.issuedAt = '2000-01-01T00:00:00Z';
    catalog.entries.length = 0;
    options.nowMs = 0;
    options.clockToleranceMs = 0;
    options.resolutionTimeoutMs = 1;
    options.maxResponseBytes = 1;
    options.signal = AbortSignal.abort(new Error('Replacement signal'));
    configure({ requirePublicAccessHeaders: false });
    await expect(pending).resolves.toEqual({ status: 'passed' });
    expect(resolver).toHaveBeenCalledExactlyOnceWith(signer, {
      requirePublicAccessHeaders: true, signal: controller.signal,
      resolutionTimeoutMs: 123_456, maxResponseBytes: 789_012,
    });
    await expect(checkCatalogEndorsement(signCatalog(), { nowMs })).resolves.toEqual({ status: 'passed' });
    expect(resolver.mock.calls[1]?.[1]).toMatchObject({ requirePublicAccessHeaders: false });
  });

  it('samples the default clock after resolution and applies the configured tolerance', async () => {
    const clock = vi.spyOn(Date, 'now').mockReturnValue(nowMs);
    const catalog = signCatalog(catalogFor(), { expiresAt: '2026-12-01T12:00:01Z' });
    resolver.mockImplementation(async () => {
      clock.mockReturnValue(nowMs + 1_000);
      return documentFor();
    });
    await expect(checkCatalogEndorsement(catalog)).resolves.toEqual({ status: 'passed' });
    await expect(checkCatalogEndorsement(catalog, { clockToleranceMs: 0 })).resolves.toEqual({ status: 'expired' });
    await expect(checkCatalogEndorsement(catalog, { nowMs, clockToleranceMs: 0 })).resolves.toEqual({ status: 'passed' });
  });

  it('rejects existing and in-flight cancellation with the exact caller reason', async () => {
    const reason = new Error('Stop verification');
    const canceled = AbortSignal.abort(reason);
    await expect(checkCatalogEndorsement(signCatalog(), { signal: canceled })).rejects.toBe(reason);
    expect(resolver).not.toHaveBeenCalled();
    const controller = new AbortController();
    resolver.mockImplementation(async () => {
      controller.abort(reason);
      return documentFor();
    });
    await expect(checkCatalogEndorsement(signCatalog(), { signal: controller.signal })).rejects.toBe(reason);
  });

  it('preserves cancellation after signature verification instead of returning an operator status', async () => {
    const controller = new AbortController();
    const reason = new Error('Canceled during crypto');
    const verify = crypto.subtle.verify.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, 'verify').mockImplementationOnce(async (...args) => {
      const result = await verify(...args);
      controller.abort(reason);
      return result;
    });
    await expect(checkCatalogEndorsement(signCatalog({ specVersion: '0.9', entries: [] }), {
      nowMs, signal: controller.signal,
    })).rejects.toBe(reason);
  });

  it.each([
    { nowMs: 0.5 },
    { clockToleranceMs: -1 },
    { resolutionTimeoutMs: 0 },
    { maxResponseBytes: 1.5 },
    { signal: {} },
  ])('rejects malformed operation options before I/O: %j', async (options) => {
    await expect(checkCatalogEndorsement(signCatalog(), options as CatalogEndorsementCheckOptions)).rejects.toBeInstanceOf(TypeError);
    expect(resolver).not.toHaveBeenCalled();
  });
});

describe('checkCatalogEndorsementWithKey', () => {
  it.each([
    { specVersion: '0.9', entries: [] },
    catalogFor({ host: { displayName: 'Other operator', identifier: 'did:web:other.example' } }),
  ])('accepts a custom profile under the supplied key without operator or profile authorization', async (catalog) => {
    const signed = signCatalog(catalog, {
      signer: 'https://signer.example/identity', profile: 'custom-profile',
    }, { kid: 'unrelated-key', jku: 'https://untrusted.example/keys' });
    await expect(checkCatalogEndorsementWithKey(signed, keyOptions())).resolves.toEqual({ status: 'passed' });
    expect(resolver).not.toHaveBeenCalled();
  });

  it('requires supplied-key cryptography before returning a time failure', async () => {
    const catalog = catalogFor();
    const metadata = { expiresAt: '2026-12-01T01:00:00Z' };
    await expect(checkCatalogEndorsementWithKey(signCatalog(catalog, metadata), keyOptions())).resolves.toEqual({ status: 'expired' });
    await expect(checkCatalogEndorsementWithKey(signCatalog(catalog, metadata, {}, otherKeys.privateKey), keyOptions())).resolves.toEqual({ status: 'invalid_signature' });
    await expect(checkCatalogEndorsementWithKey(signCatalog(catalog, {
      issuedAt: '2027-01-01T00:00:00Z',
    }), keyOptions())).resolves.toEqual({ status: 'not_yet_valid' });
    expect(resolver).not.toHaveBeenCalled();
  });

  it('captures the supplied key, time options, and signature before asynchronous crypto', async () => {
    const catalog = signCatalog(catalogFor(), { issuedAt: '2026-12-01T12:00:30Z' });
    const options = { ...keyOptions(), clockToleranceMs: 60_000 };
    const pending = checkCatalogEndorsementWithKey(catalog, options);
    options.publicKey = otherKeys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    options.expectedAlgorithm = 'ES384' as 'ES256';
    options.nowMs = 0;
    options.clockToleranceMs = 0;
    catalog.signature.issuedAt = '2040-01-01T00:00:00Z';
    catalog.entries.push({ identifier: 'changed', type: 'application/json', data: null });
    await expect(pending).resolves.toEqual({ status: 'passed' });
  });

  it('samples the default clock after crypto completes', async () => {
    const clock = vi.spyOn(Date, 'now').mockReturnValue(nowMs);
    const verify = crypto.subtle.verify.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, 'verify').mockImplementationOnce(async (...args) => {
      const result = await verify(...args);
      clock.mockReturnValue(nowMs + 1_000);
      return result;
    });
    const { nowMs: _nowMs, ...options } = keyOptions();
    await expect(checkCatalogEndorsementWithKey(signCatalog(catalogFor(), {
      expiresAt: '2026-12-01T12:00:01Z',
    }), options)).resolves.toEqual({ status: 'expired' });
  });

  it.each([
    { nowMs: Number.MAX_SAFE_INTEGER + 1 },
    { clockToleranceMs: 0.5 },
    { publicKey: {} },
    { expectedAlgorithm: 'ES384' },
  ])('rejects invalid supplied-key options: %j', async (options) => {
    await expect(checkCatalogEndorsementWithKey(signCatalog(), {
      ...keyOptions(), ...options,
    } as CatalogEndorsementWithKeyCheckOptions)).rejects.toBeInstanceOf(TypeError);
  });
});
