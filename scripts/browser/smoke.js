import * as sdk from 'ai-catalog-sdk';
import { aiCatalogSchema, policyUrlsSchema } from 'ai-catalog-sdk/zod';
import { aiCatalogJsonSchema } from 'ai-catalog-sdk/json-schema';

const fixture = await (await fetch('/fixture')).json();
const checks = [];
async function check(name, operation) {
  try {
    await operation();
    checks.push({ name, passed: true });
  } catch (error) {
    checks.push({ name, passed: false, error: error.stack ?? String(error) });
  }
}
function equal(actual, expected) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(JSON.stringify({ actual, expected }));
  }
}
function found(result) {
  equal(result.status, 'found');
  return result;
}
const entryFor = (path) => ({
  identifier: 'nested', type: 'application/ai-catalog+json', url: fixture.origin + path,
});
const nowMs = Date.parse('2026-11-20T12:00:00Z');
const publicKey = await crypto.subtle.importKey('jwk', fixture.publicKey,
  { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
const signatureOptions = { publicKey, expectedAlgorithm: 'ES256', nowMs };

await check('JavaScript entry points run without Node globals', () => {
  equal([typeof globalThis.Buffer, typeof globalThis.process, isSecureContext], ['undefined', 'undefined', true]);
  const value = { specVersion: '0.9', entries: [], future: { kept: true } };
  equal(sdk.parseCatalog(value), value);
  equal(aiCatalogSchema.parse(value), value);
  equal(aiCatalogJsonSchema.$schema, 'https://json-schema.org/draft/2020-12/schema');
});
await check('canonical JSON bytes match Node', () => {
  equal(Array.from(sdk.canonicalizeJsonValueToBytes(fixture.json)), fixture.canonical);
});
for (const algorithm of ['sha256', 'sha384', 'sha512']) {
  await check(`${algorithm} hashes JSON and byte subviews identically to Node crypto`, async () => {
    const bytes = new Uint8Array([9, ...fixture.bytes, 8]).subarray(1, -1);
    equal(await sdk.createDigest(bytes, algorithm), fixture.digests[algorithm].bytes);
    equal(await sdk.createDigest(fixture.json, algorithm), fixture.digests[algorithm].json);
  });
}
await check('digest verification distinguishes match and mismatch', async () => {
  equal(await sdk.checkDigest(fixture.json, fixture.digests.sha256.json), { status: 'match' });
  equal(await sdk.checkDigest(fixture.json, `sha256:${'0'.repeat(64)}`), { status: 'mismatch' });
});
await check('Node signatures verify with native browser CryptoKey', async () => {
  equal(await sdk.checkTrustManifestSignature(fixture.manifest, signatureOptions), { status: 'valid' });
  equal(await sdk.checkCatalogSignature(fixture.catalog, signatureOptions), { status: 'valid' });
});
await check('tampered signed content fails verification', async () => {
  equal(await sdk.checkTrustManifestSignature({ ...fixture.manifest, extensions: { changed: true } },
    signatureOptions), { status: 'invalid_signature' });
});
await check('catalog supplied-key context accepts the native browser key without operator attribution', async () => {
  equal(await sdk.checkCatalogEndorsementWithKey(fixture.catalog, signatureOptions), { status: 'passed' });
  equal(await sdk.checkCatalogEndorsementWithKey(fixture.mismatchedOperatorCatalog, signatureOptions), { status: 'passed' });
});
await check('catalog authentication resolves its DID over real browser HTTPS', async () => {
  equal(await sdk.checkCatalogEndorsement(fixture.catalog, { nowMs }), { status: 'passed' });
});
await check('authenticated catalog roots distinguish absent and case-sensitive operator identities', async () => {
  equal(await sdk.checkCatalogEndorsement(fixture.missingOperatorCatalog, { nowMs }), {
    status: 'operator_identifier_missing',
  });
  equal(await sdk.checkCatalogEndorsement(fixture.mismatchedOperatorCatalog, { nowMs }), {
    status: 'operator_mismatch',
  });
});
await check('catalog cryptography and time failures precede operator-policy results', async () => {
  equal(await sdk.checkCatalogEndorsement({ ...fixture.missingOperatorCatalog, future: true }, { nowMs }), {
    status: 'invalid_signature',
  });
  equal(await sdk.checkCatalogEndorsement(fixture.expiredCatalog, { nowMs, clockToleranceMs: 0 }), { status: 'expired' });
});
await check('entry verification resolves its DID over real browser HTTPS', async () => {
  const result = await sdk.checkEntryEndorsements({ ...fixture.entry, trustManifests: [fixture.manifest] }, { nowMs });
  equal(result.status, 'checked');
  equal(result.manifests.map(({ status, isPublisherEndorsement }) => ({ status, isPublisherEndorsement })),
    [{ status: 'passed', isPublisherEndorsement: true }]);
});

const policyKey = 'https://ai-catalog.org/extensions/policy-urls';
await check('Node-generated selected extension digests verify in the browser', async () => {
  const report = await sdk.checkEntryEndorsements({ ...fixture.extensionEntry, trustManifests: [fixture.selectedManifest] }, { nowMs });
  equal(report.status, 'checked');
  const result = report.manifests[0];
  equal([result.status, result.isPublisherEndorsement], ['passed', true]);
  equal(result.extensionChecks, {
    [policyKey]: { status: 'match' },
    'com.example.null': { status: 'match' },
  });
});
await check('replayed manifests reuse extension hashing and retain independent browser results', async () => {
  const entry = {
    ...fixture.extensionEntry,
    trustManifests: Array.from({ length: 3 }, () => structuredClone(fixture.selectedManifest)),
  };
  const policyJson = new TextDecoder().decode(
    sdk.canonicalizeJsonValueToBytes(entry.extensions[policyKey]),
  );
  const digest = crypto.subtle.digest;
  let policyHashes = 0;
  crypto.subtle.digest = function (algorithm, bytes) {
    if (new TextDecoder().decode(bytes) === policyJson) policyHashes += 1;
    return digest.call(this, algorithm, bytes);
  };
  try {
    const report = await sdk.checkEntryEndorsements(entry, { nowMs });
    equal(report.status, 'checked');
    equal(policyHashes, 1);
    equal(report.manifests.map(result => [result.status, result.extensionChecks[policyKey].status]),
      [['passed', 'match'], ['passed', 'match'], ['passed', 'match']]);
    equal(report.manifests[0].extensionChecks === report.manifests[1].extensionChecks, false);
    equal(report.manifests[0].extensionChecks[policyKey] === report.manifests[1].extensionChecks[policyKey], false);
  } finally {
    crypto.subtle.digest = digest;
  }
});
await check('publisher extension verification checks declared keys against captured browser inputs', async () => {
  const entry = { ...structuredClone(fixture.extensionEntry), trustManifests: [fixture.extensionManifest] };
  const pending = sdk.checkEntryEndorsements(entry, { nowMs });
  entry.extensions[policyKey].privacyPolicyUrl = 'https://publisher.example/replacement';
  const report = await pending;
  equal(report.status, 'checked');
  const result = report.manifests[0];
  equal([result.status, result.isPublisherEndorsement], ['passed', true]);
  equal(result.extensionChecks, {
    [policyKey]: { status: 'match' },
    'com.example.null': { status: 'match' },
    'com.example.absent': { status: 'not_in_entry' },
  });
});
await check('publisher policy URLs are selected from a real verified browser report', async () => {
  const entry = { ...fixture.extensionEntry, trustManifests: [fixture.extensionManifest] };
  const parsedPolicyUrls = policyUrlsSchema.safeParse(entry.extensions?.[policyKey]);
  equal(parsedPolicyUrls.success, true);
  const report = await sdk.checkEntryEndorsements(entry, { nowMs });
  equal(report.status, 'checked');
  const policyUrlsEndorsements = report.manifests.filter(sdk.endorsesExtension(policyKey));
  equal(policyUrlsEndorsements.some(endorsement => endorsement.isPublisherEndorsement), true);
  equal(policyUrlsEndorsements.map(endorsement => endorsement.manifest.contributor),
    [fixture.extensionManifest.contributor]);
  equal(parsedPolicyUrls.data, fixture.extensionEntry.extensions[policyKey]);
  equal(report.manifests.filter(sdk.endorsesExtension('com.example.absent')), []);
  equal(report.manifests.filter(sdk.endorsesExtension('com.example.unendorsed')), []);
  equal('value' in policyUrlsEndorsements[0].extensionChecks[policyKey], false);
});
await check('policy URLs schema preserves unknown JSON and rejects malformed sibling fields', () => {
  const value = {
    ...fixture.extensionEntry.extensions[policyKey],
    termsOfServiceUrl: 'https://publisher.example/terms',
    future: { values: [null, true, 42, 'retained'] },
  };
  const parsed = policyUrlsSchema.safeParse(value);
  equal(parsed.success, true);
  equal(parsed.data, value);
  for (const malformed of [
    { ...value, privacyPolicyUrl: 42 },
    { ...value, termsOfServiceUrl: null },
  ]) {
    equal(policyUrlsSchema.safeParse(malformed).success, false);
  }
});
await check('supplied-key browser checks keep declared extension failures independent', async () => {
  const entry = structuredClone(fixture.extensionEntry);
  entry.extensions[policyKey].privacyPolicyUrl = 'https://publisher.example/replacement';
  const changed = await sdk.checkEntryEndorsementWithKey(entry, fixture.extensionManifest, signatureOptions);
  equal(changed.status, 'passed');
  equal(changed.extensionChecks, {
    [policyKey]: { status: 'mismatch' },
    'com.example.null': { status: 'match' },
    'com.example.absent': { status: 'not_in_entry' },
  });
  const undeclared = await sdk.checkEntryEndorsementWithKey(entry, fixture.manifest, signatureOptions);
  equal(undeclared.status, 'passed');
  equal(undeclared.extensionChecks, {});
});

const signingKey = await crypto.subtle.importKey('jwk', fixture.privateKey,
  { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
const createBrowserJws = async ({ payload, typ }) => {
  equal(Object.hasOwn(JSON.parse(new TextDecoder().decode(payload)), 'subjectSource'), false);
  const protectedHeader = base64url(new TextEncoder().encode(JSON.stringify({
    alg: 'ES256', typ, kid: 'did:web:publisher.example#key',
  })));
  const input = `${protectedHeader}.${base64url(payload)}`;
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey,
    new TextEncoder().encode(input));
  return `${input}.${base64url(new Uint8Array(signature))}`;
};
const browserManifest = await sdk.signTrustManifest({
  contributor: 'did:web:publisher.example',
  subjectSource: { entry: fixture.extensionEntry, extensionKeys: Object.freeze([policyKey, 'com.example.null', policyKey]) },
}, createBrowserJws, { issuedAt: '2026-11-19T00:00:00Z' });
await check('browser signing helper produces a verifiable signature', async () => {
  equal(await sdk.checkTrustManifestSignature(browserManifest, signatureOptions), { status: 'valid' });
  equal(Object.hasOwn(browserManifest, 'subjectSource'), false);
});
await check('browser-generated selected digests pass publisher verification', async () => {
  const report = await sdk.checkEntryEndorsements({ ...fixture.extensionEntry, trustManifests: [browserManifest] }, { nowMs });
  equal(report.status, 'checked');
  const result = report.manifests[0];
  equal([result.status, result.isPublisherEndorsement], ['passed', true]);
  equal(result.extensionChecks, {
    [policyKey]: { status: 'match' },
    'com.example.null': { status: 'match' },
  });
  equal(report.manifests.filter(sdk.endorsesExtension(policyKey)).length, 1);
  equal(report.manifests.filter(sdk.endorsesExtension('com.example.unendorsed')), []);
});
await check('browser signing retains explicit subjects', async () => {
  const explicitManifest = await sdk.signTrustManifest({
    contributor: fixture.extensionManifest.contributor, subject: fixture.extensionManifest.subject,
  }, createBrowserJws, { issuedAt: '2026-11-19T00:00:00Z' });
  const result = await sdk.checkEntryEndorsementWithKey(fixture.extensionEntry, explicitManifest, signatureOptions);
  equal(result.status, 'passed');
  equal(result.extensionChecks, {
    [policyKey]: { status: 'match' },
    'com.example.null': { status: 'match' },
    'com.example.absent': { status: 'not_in_entry' },
  });
});
await check('invalid browser subject sources reject before the signer runs', async () => {
  let callbackCalls = 0;
  for (const input of [
    { contributor: fixture.manifest.contributor },
    { contributor: fixture.manifest.contributor, subject: fixture.manifest.subject, subjectSource: { entry: fixture.entry } },
    { contributor: fixture.manifest.contributor, subjectSource: { entry: fixture.extensionEntry, extensionKeys: ['com.example.absent'] } },
  ]) {
    let error;
    try {
      await sdk.signTrustManifest(input, value => {
        callbackCalls += 1;
        return createBrowserJws(value);
      });
    } catch (caught) {
      error = caught;
    }
    if (!(error instanceof TypeError)) throw new Error('Invalid subject source must reject with TypeError.');
  }
  equal(callbackCalls, 0);
});

await check('cross-origin catalog loading retains decoded gzip bytes', async () => {
  const result = found(await sdk.loadCatalogFromEntry(entryFor('/catalog')));
  equal(Array.from(result.bytes), fixture.catalogBytes);
  equal(await sdk.checkDigest(result.bytes, fixture.catalogDigest), { status: 'match' });
});
await check('automatic redirect reports the final catalog URL', async () => {
  equal(found(await sdk.loadCatalogFromEntry(entryFor('/redirect'))).url, `${fixture.origin}/catalog`);
});
await check('decoded byte limit bounds compressed responses', async () => {
  equal((await sdk.loadCatalogFromEntry(entryFor('/catalog'), { maxResponseBytes: 128 })).status, 'fetch_failed');
});
await check('timeout includes an unfinished response body', async () => {
  equal((await sdk.loadCatalogFromEntry(entryFor('/stall'), { resourceTimeoutMs: 100 })).status, 'fetch_failed');
});
await check('caller cancellation rejects with its exact reason', async () => {
  const controller = new AbortController();
  const reason = { canceled: 'browser test' };
  const request = sdk.loadCatalogFromEntry(entryFor('/stall'), { signal: controller.signal });
  const timer = setTimeout(() => controller.abort(reason), 20);
  try {
    await request;
    throw new Error('The canceled operation resolved.');
  } catch (error) {
    if (error !== reason) throw error;
  } finally {
    clearTimeout(timer);
  }
});
await check('invalid UTF-8 is an invalid catalog result', async () => {
  equal((await sdk.loadCatalogFromEntry(entryFor('/invalid-utf8'))).status, 'invalid_catalog');
});
await check('advertised catalog failures are terminal', async () => {
  equal((await sdk.discoverCatalog(`${fixture.origin}/broken-advertisement`)).status, 'fetch_failed');
});
await check('well-known-only discovery skips an advertised failure', async () => {
  found(await sdk.discoverCatalog(`${fixture.origin}/broken-advertisement`, { strategy: 'well-known' }));
});
await check('normal browser visibility hides unexposed advertisements', async () => {
  equal((await fetch(`${fixture.origin}/hidden-link`)).headers.get('Link'), null);
  found(await sdk.discoverCatalog(`${fixture.origin}/hidden-link`));
});
await check('normal mode allows readable responses without inspection headers', async () => {
  equal((await sdk.loadCatalogFromEntry(entryFor('/no-cors'))).status, 'fetch_failed');
  found(await sdk.loadCatalogFromEntry(entryFor('/no-expose')));
  equal((await sdk.discoverCatalog('https://no-expose.publisher.example/page', { strategy: 'well-known' })).status,
    'not_found');
});

await check('strict mode requires exposure declarations even for readable same-origin responses', async () => {
  const url = `${location.origin}/same-origin`;
  equal((await fetch(url)).headers.get('Access-Control-Allow-Origin'), '*');
  const entry = { identifier: 'nested', type: 'application/ai-catalog+json', url };
  found(await sdk.loadCatalogFromEntry(entry));
  sdk.configure({ requirePublicAccessHeaders: true });
  try {
    equal((await sdk.loadCatalogFromEntry(entry)).status, 'fetch_failed');
  } finally {
    sdk.configure({ requirePublicAccessHeaders: false });
  }
});

await check('normal mode resolves a readable DID without inspection headers', async () => {
  const result = await sdk.checkEntryEndorsements({ ...fixture.entry, trustManifests: [fixture.noExposeManifest] }, { nowMs });
  equal(result.status, 'checked');
  equal(result.manifests[0].status, 'passed');
});

await check('entry verification captures configuration before asynchronous digest work', async () => {
  const entry = { ...fixture.entry, trustManifests: [fixture.noExposeManifest] };
  const ordinaryRequest = sdk.checkEntryEndorsements(entry, { nowMs });
  sdk.configure({ requirePublicAccessHeaders: true });
  try {
    const ordinary = await ordinaryRequest;
    equal(ordinary.status, 'checked');
    equal(ordinary.manifests[0].status, 'passed');
    const strictRequest = sdk.checkEntryEndorsements(entry, { nowMs });
    sdk.configure({ requirePublicAccessHeaders: false });
    const strict = await strictRequest;
    equal(strict.status, 'checked');
    equal(strict.manifests[0].status, 'issuer_check_failed');
  } finally {
    sdk.configure({ requirePublicAccessHeaders: false });
  }
});

sdk.configure({ requirePublicAccessHeaders: true });
await check('strict mode accepts the response contract and exposed advertisement', async () => {
  found(await sdk.discoverCatalog(`${fixture.origin}/advertised`));
  found(await sdk.loadCatalogFromEntry(entryFor('/catalog')));
  found(await sdk.loadCatalogFromEntry(entryFor('/redirect')));
  equal((await sdk.loadCatalogFromEntry(entryFor('/redirect-no-expose'))).status, 'fetch_failed');
});
await check('strict mode follows public redirects without intermediate header exposure', async () => {
  equal(found(await sdk.loadCatalogFromEntry(entryFor('/redirect-chain'))).url, `${fixture.origin}/catalog`);
});
await check('strict mode preserves browser access through an origin-specific redirect', async () => {
  equal(found(await sdk.loadCatalogFromEntry(entryFor('/redirect-origin'))).url, `${fixture.origin}/catalog`);
});
await check('strict mode preserves browser access through a same-origin redirect without CORS headers', async () => {
  const entry = { identifier: 'nested', type: 'application/ai-catalog+json', url: `${location.origin}/same-origin-redirect` };
  equal(found(await sdk.loadCatalogFromEntry(entry)).url, `${fixture.origin}/catalog`);
});
await check('strict mode fails when a cross-origin redirect omits browser permission', async () => {
  equal((await sdk.loadCatalogFromEntry(entryFor('/redirect-no-cors'))).status, 'fetch_failed');
});
await check('strict mode allows well-known fallback after a verifiably absent advertisement', async () => {
  found(await sdk.discoverCatalog(`${fixture.origin}/page`));
});
await check('strict mode checks advertisement visibility even if Link is hidden', async () => {
  equal((await sdk.discoverCatalog(`${fixture.origin}/hidden-link`)).status, 'fetch_failed');
});
await check('strict mode treats unreadable and uninspectable responses as the same failure', async () => {
  const blocked = await sdk.loadCatalogFromEntry(entryFor('/no-cors'));
  const uninspectable = await sdk.loadCatalogFromEntry(entryFor('/no-expose'));
  equal([blocked.status, uninspectable.status], ['fetch_failed', 'fetch_failed']);
  equal(blocked.error.message, uninspectable.error.message);
});
await check('strict mode retains the native browser fetch failure as a diagnostic cause', async () => {
  const blocked = await sdk.loadCatalogFromEntry(entryFor('/no-cors'));
  equal(blocked.status, 'fetch_failed');
  let cause = blocked.error.cause;
  while (cause instanceof Error && !(cause instanceof TypeError)) cause = cause.cause;
  if (!(cause instanceof TypeError)) throw new Error('The native fetch TypeError was not retained.');
});
await check('strict mode checks headers before interpreting a 404 as absence', async () => {
  const blocked = await sdk.discoverCatalog('https://no-cors.publisher.example/page', { strategy: 'well-known' });
  const uninspectable = await sdk.discoverCatalog('https://no-expose.publisher.example/page', { strategy: 'well-known' });
  equal([blocked.status, uninspectable.status], ['fetch_failed', 'fetch_failed']);
  equal(blocked.error.message, uninspectable.error.message);
  equal((await sdk.discoverCatalog('https://missing.publisher.example/page', { strategy: 'well-known' })).status,
    'not_found');
});
await check('strict mode propagates into automatic DID resolution through redirects', async () => {
  const result = await sdk.checkEntryEndorsements({ ...fixture.entry, trustManifests: [fixture.manifest] }, { nowMs });
  equal(result.status, 'checked');
  equal(result.manifests[0].status, 'passed');
  const uninspectable = await sdk.checkEntryEndorsements({ ...fixture.entry, trustManifests: [fixture.noExposeManifest] }, { nowMs });
  equal(uninspectable.status, 'checked');
  equal(uninspectable.manifests[0].status, 'issuer_check_failed');
});
sdk.configure({ requirePublicAccessHeaders: false });

await fetch('/results', { method: 'POST', body: JSON.stringify({ checks, browserManifest }) });
