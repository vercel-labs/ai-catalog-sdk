import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
const temporaryDirectory = await mkdtemp(join(tmpdir(), 'ai-catalog-sdk-'));
const consumerDirectory = join(temporaryDirectory, 'consumer');
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const node = process.execPath;
const childEnvironment = { ...process.env };
for (const key of Object.keys(childEnvironment)) {
  if (
    key.startsWith('npm_package_') ||
    key.startsWith('npm_lifecycle_') ||
    [
      'INIT_CWD',
      'PNPM_SCRIPT_SRC_DIR',
      'npm_command',
      'npm_config_user_agent',
      'npm_execpath',
      'npm_node_execpath',
    ].includes(key)
  ) {
    delete childEnvironment[key];
  }
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd ?? root,
    encoding: 'utf8',
    env: childEnvironment,
    stdio: options.capture ? 'pipe' : 'inherit',
  });
  if (result.status !== 0) {
    if (options.capture) {
      process.stderr.write(result.stdout ?? '');
      process.stderr.write(result.stderr ?? '');
    }
    throw new Error(
      `${command} ${args.join(' ')} failed with exit code ${result.status}`,
    );
  }
  return result.stdout ?? '';
}

try {
  const packOutput = run(
    npm,
    ['pack', '--json', '--pack-destination', temporaryDirectory],
    { capture: true },
  );
  const [packed] = JSON.parse(packOutput);
  if (!packed?.filename) {
    throw new Error('npm pack did not report a tarball filename');
  }

  console.log(`Packed ${packed.filename}`);
  for (const file of packed.files ?? []) console.log(`  ${file.path}`);

  await mkdir(consumerDirectory);
  await writeFile(
    join(consumerDirectory, 'package.json'),
    JSON.stringify({ private: true, type: 'module' }, null, 2),
  );
  run(
    npm,
    [
      'install',
      '--ignore-scripts',
      '--no-package-lock',
      '--no-audit',
      '--no-fund',
      '--fetch-retries=1',
      '--fetch-timeout=30000',
      '@types/node@24.12.4',
      'zod@4.6.6',
      join(temporaryDirectory, packed.filename),
    ],
    { cwd: consumerDirectory },
  );

  await writeFile(
    join(consumerDirectory, 'smoke.mjs'),
    `import { strict as assert } from 'node:assert';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import * as core from ${JSON.stringify(pkg.name)};
import { assertValidCatalog, CatalogParseError, CatalogValidationError, extensionKeys, implementedSpecRevision, parseCatalog } from ${JSON.stringify(pkg.name)};
import { aiCatalogSchema, policyUrlsSchema } from ${JSON.stringify(`${pkg.name}/zod`)};
import { aiCatalogJsonSchema } from ${JSON.stringify(`${pkg.name}/json-schema`)};
import { discoverCatalog, loadCatalogFromEntry, canonicalizeJsonValueToBytes, checkEntryEndorsements, checkEntryEndorsementWithKey, checkCatalogEndorsement, checkCatalogEndorsementWithKey, checkCatalogSignature, checkDigest, checkTrustManifestSignature, createDigest, createCatalogSignaturePayload, createTrustManifestSignaturePayload, endorsesExtension, signTrustManifest } from ${JSON.stringify(pkg.name)};
import rawSchema from ${JSON.stringify(`${pkg.name}/schema/ai-catalog.schema.json`)} with { type: 'json' };

const value = { specVersion: '0.9', entries: [] };
for (const name of ['discoverCatalog', 'loadCatalogFromEntry', 'checkEntryEndorsements', 'checkEntryEndorsementWithKey', 'checkCatalogEndorsement', 'checkCatalogEndorsementWithKey', 'createDigest', 'endorsesExtension', 'signTrustManifest']) {
  assert.equal(typeof core[name], 'function');
}
for (const path of ['node', 'browser', 'discovery', 'verification']) {
  await assert.rejects(import(${JSON.stringify(pkg.name)} + '/' + path), {
    code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
  });
}
const blockedDiscoveryUrl = 'https://127.0.0.1/catalog.json';
const blockedDiscovery = await discoverCatalog(blockedDiscoveryUrl);
assert.equal(blockedDiscovery.status, 'fetch_failed');
assert.equal(blockedDiscovery.url, blockedDiscoveryUrl);
assert.ok(blockedDiscovery.error instanceof Error);
for (const input of ['/catalog.json', 'http://example.com/', new URL(blockedDiscoveryUrl), null]) {
  await assert.rejects(discoverCatalog(input));
}
for (const discoveryOptions of [
  { resourceTimeoutMs: 0 }, { resourceTimeoutMs: Infinity },
  { maxResponseBytes: 0 }, { maxResponseBytes: 1.5 },
]) {
  await assert.rejects(discoverCatalog(blockedDiscoveryUrl, discoveryOptions));
}
const discoveryCancellation = new AbortController();
const discoveryCancellationReason = { message: 'Packed discovery cancellation' };
discoveryCancellation.abort(discoveryCancellationReason);
await assert.rejects(discoverCatalog('https://example.com/', {
  signal: discoveryCancellation.signal,
}), error => error === discoveryCancellationReason);
const catalogLoadEntry = { identifier: 'catalog', type: 'application/ai-catalog+json', data: value };
assert.deepEqual(await loadCatalogFromEntry(catalogLoadEntry), { status: 'found', catalog: value });
const catalogLoadBase = 'https://EXAMPLE.com:443/releases/../root.json#existing';
assert.deepEqual(await loadCatalogFromEntry(catalogLoadEntry, { baseUrl: catalogLoadBase }), {
  status: 'found', catalog: value, url: catalogLoadBase,
});
const invalidCatalogLoad = await loadCatalogFromEntry({ ...catalogLoadEntry, data: null });
assert.equal(invalidCatalogLoad.status, 'invalid_catalog');
assert.ok(invalidCatalogLoad.error instanceof CatalogParseError);
assert.equal(Object.hasOwn(invalidCatalogLoad, 'url'), false);
assert.equal(Object.hasOwn(invalidCatalogLoad, 'bytes'), false);
const blockedCatalogLoad = await loadCatalogFromEntry({
  identifier: 'catalog', type: 'application/ai-catalog+json', url: blockedDiscoveryUrl,
});
assert.equal(blockedCatalogLoad.status, 'fetch_failed');
assert.equal(blockedCatalogLoad.url, blockedDiscoveryUrl);
const relativeCatalogLoad = await loadCatalogFromEntry({
  identifier: 'catalog', type: 'application/ai-catalog+json', url: './child.json',
});
assert.equal(relativeCatalogLoad.status, 'fetch_failed');
assert.equal(relativeCatalogLoad.url, './child.json');
await assert.rejects(loadCatalogFromEntry({ ...catalogLoadEntry, type: 'application/json' }), TypeError);
await assert.rejects(loadCatalogFromEntry(catalogLoadEntry, {
  signal: discoveryCancellation.signal,
}), error => error === discoveryCancellationReason);
assert.deepEqual(parseCatalog(value).entries, []);
for (const specVersion of ['1.0', '1.99']) {
  const draftCatalog = { ...value, specVersion };
  assert.deepEqual(parseCatalog(draftCatalog), draftCatalog);
  assert.equal(assertValidCatalog(draftCatalog), undefined);
}
assert.throws(() => parseCatalog({ ...value, specVersion: '2.0' }), CatalogParseError);
assert.equal(assertValidCatalog(value), undefined);
const invalidUnicode = String.fromCharCode(0xd800);
for (const [catalog, path] of [
  [{ ...value, future: invalidUnicode }, ['future']],
  [{ ...value, additionalSignatures: { note: invalidUnicode } }, ['additionalSignatures', 'note']],
  [{ ...value, extensions: { [invalidUnicode]: true } }, ['extensions', invalidUnicode]],
]) {
  assert.deepEqual(parseCatalog(catalog), catalog);
  assert.equal(aiCatalogSchema.safeParse(catalog).success, true);
  assert.throws(() => assertValidCatalog(catalog), error =>
    error instanceof CatalogValidationError && error.issues.some(issue =>
      issue.code === 'invalid_json_value' && JSON.stringify(issue.path) === JSON.stringify(path)));
}
assert.throws(() => parseCatalog({ ...value, entries: [null] }), CatalogParseError);
const opaqueHostManifest = { formerField: ['opaque', 1, null] };
const catalogWithOpaqueHost = parseCatalog({
  ...value,
  host: { displayName: 'Example', trustManifest: opaqueHostManifest },
});
assert.deepEqual(catalogWithOpaqueHost.host.trustManifest, opaqueHostManifest);
assert.equal(aiCatalogSchema.safeParse(value).success, true);
const futureContentCatalog = {
  ...value,
  entries: [{
    identifier: 'future-content',
    type: 'application/json',
    data: null,
    trustManifests: [{ contributor: 'urn:example:contributor', futureEvidence: null }],
  }],
};
assert.deepEqual(parseCatalog(futureContentCatalog), futureContentCatalog);
assert.equal(aiCatalogSchema.safeParse(futureContentCatalog).success, true);
const futureContentReport = await checkEntryEndorsements(futureContentCatalog.entries[0]);
assert.equal(futureContentReport.status, 'checked');
assert.deepEqual(futureContentReport.manifests.map(result => result.status), ['unsigned']);
for (const futureFields of [{}, { futureEvidence: null }]) {
  const malformedCatalog = {
    ...value,
    entries: [{
      ...futureContentCatalog.entries[0],
      trustManifests: [{ contributor: 'urn:example:contributor', attestations: 'invalid', ...futureFields }],
    }],
  };
  assert.throws(() => parseCatalog(malformedCatalog));
  assert.equal(aiCatalogSchema.safeParse(malformedCatalog).success, false);
}
assert.equal(aiCatalogJsonSchema.$id, rawSchema.$id);
assert.equal(implementedSpecRevision.commit, '4940f32f38142ca83327b4b0700477d172e29fa5');
assert.equal(implementedSpecRevision.specVersion, '0.9');
assert.equal(implementedSpecRevision.status, 'release-candidate');
const decode = bytes => new TextDecoder().decode(bytes);
assert.equal(decode(canonicalizeJsonValueToBytes({ b: 2, a: 1 })), '{"a":1,"b":2}');
const signatureMetadata = { signer: 'did:example:alice', profile: 'https://example.com/profiles/custom-v1', issuedAt: '2026-08-31T00:00:00Z' };
const payloadCatalog = {
  ...value,
  signature: { ...signatureMetadata, jws: 'excluded' },
  additionalSignatures: ['excluded'],
  extension: { signature: { jws: 'retained' }, additionalSignatures: ['retained'] },
};
const catalogPayload = JSON.parse(decode(createCatalogSignaturePayload(payloadCatalog)));
assert.deepEqual(
  createCatalogSignaturePayload({ ...payloadCatalog, additionalSignatures: invalidUnicode }),
  createCatalogSignaturePayload(payloadCatalog),
);
assert.deepEqual(catalogPayload.signature, signatureMetadata);
assert.equal(Object.hasOwn(catalogPayload, 'additionalSignatures'), false);
assert.deepEqual(catalogPayload.extension, payloadCatalog.extension);
const manifestPayload = JSON.parse(decode(createTrustManifestSignaturePayload({ contributor: 'did:example:alice', signature: { ...signatureMetadata, jws: 'excluded' }, additionalSignatures: null })));
assert.deepEqual(manifestPayload, { contributor: 'did:example:alice', signature: signatureMetadata });
assert.equal((await checkDigest(new Uint8Array(), 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')).status, 'match');
assert.equal(await createDigest(new Uint8Array()), 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
const canonicalDigest = 'sha256:43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777';
assert.equal(await createDigest({ b: 2, a: 1 }), canonicalDigest);
assert.equal(await createDigest({ a: 1, b: 2 }), canonicalDigest);
assert.equal((await checkDigest(new TextEncoder().encode('{"a":1,"b":2}'), canonicalDigest)).status, 'match');
assert.equal((await checkDigest({ b: 2, a: 1 }, canonicalDigest)).status, 'match');
assert.equal((await checkDigest({ a: 1, b: 2 }, canonicalDigest)).status, 'match');
assert.equal((await checkDigest({ a: 1, b: 3 }, canonicalDigest)).status, 'mismatch');
const stringDigest = 'sha256:' + createHash('sha256').update('"abc"').digest('hex');
assert.equal(await createDigest('abc'), stringDigest);
assert.notEqual(stringDigest, await createDigest(new TextEncoder().encode('abc')));
assert.equal((await checkDigest(new TextEncoder().encode('"abc"'), stringDigest)).status, 'match');
assert.equal((await checkDigest('abc', stringDigest)).status, 'match');
assert.equal((await checkDigest(new TextEncoder().encode('abc'), stringDigest)).status, 'mismatch');
for (const [jsonValue, canonicalText] of [[[97, 98, 99], '[97,98,99]'], [null, 'null']]) {
  const expectedDigest = 'sha256:' + createHash('sha256').update(canonicalText).digest('hex');
  assert.equal((await checkDigest(jsonValue, expectedDigest)).status, 'match');
}
const sha384Digest = await createDigest(Buffer.from('abc'), 'sha384');
assert.ok(sha384Digest.startsWith('sha384:'));
assert.equal((await checkDigest(Buffer.from('abc'), sha384Digest)).status, 'match');

const keys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
function createJws({ payload, typ }, representation = 'compact', headerFields = {}) {
  const protectedSegment = Buffer.from(JSON.stringify({ alg: 'ES256', typ, ...headerFields })).toString('base64url');
  const payloadSegment = Buffer.from(payload).toString('base64url');
  const signatureSegment = sign('sha256', Buffer.from(protectedSegment + '.' + payloadSegment), {
    key: keys.privateKey, dsaEncoding: 'ieee-p1363',
  }).toString('base64url');
  if (representation === 'flattened') return { protected: protectedSegment, payload: payloadSegment, signature: signatureSegment };
  return protectedSegment + '.' + (representation === 'detached' ? '' : payloadSegment) + '.' + signatureSegment;
}
const catalogForSignature = { ...value, signature: signatureMetadata };
const catalogJws = createJws({ payload: createCatalogSignaturePayload(catalogForSignature), typ: 'ai-catalog+jws' }, 'detached');
const signedCatalog = { ...catalogForSignature, signature: { ...signatureMetadata, jws: catalogJws } };
const publicKey = keys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
const bindingOptions = { publicKey, expectedAlgorithm: 'ES256' };
assert.equal((await checkCatalogSignature(signedCatalog, bindingOptions)).status, 'valid');
assertValidCatalog(signedCatalog);

const catalogNow = Date.parse(signatureMetadata.issuedAt);
const catalogOptions = { ...bindingOptions, nowMs: catalogNow, clockToleranceMs: 0 };
function signCatalog(input) {
  return {
    ...input,
    signature: { ...input.signature, jws: createJws({
      payload: createCatalogSignaturePayload(input), typ: 'ai-catalog+jws',
    }, 'detached') },
  };
}
assert.deepEqual(await checkCatalogEndorsementWithKey(signedCatalog, catalogOptions), { status: 'passed' });
assert.deepEqual(await checkCatalogEndorsement(signedCatalog, { nowMs: catalogNow }), {
  status: 'profile_not_implemented', profile: signatureMetadata.profile,
});
assert.deepEqual(await checkCatalogEndorsementWithKey(value, catalogOptions), { status: 'unsigned' });
const malformedRoot = await checkCatalogEndorsementWithKey({ ...signedCatalog, entries: [null] }, catalogOptions);
assert.equal(malformedRoot.status, 'invalid_catalog');
assert.ok(malformedRoot.error instanceof CatalogParseError);
const invalidDeclaration = await checkCatalogEndorsementWithKey({
  ...signedCatalog, signature: { ...signedCatalog.signature, issuedAt: 'yesterday' },
}, catalogOptions);
assert.equal(invalidDeclaration.status, 'invalid_catalog');
assert.ok(invalidDeclaration.error instanceof CatalogValidationError);
assert.ok(invalidDeclaration.error.issues.length > 0);
assert.deepEqual(await checkCatalogEndorsementWithKey({
  ...signedCatalog, future: 'changed after signing',
}, catalogOptions), { status: 'invalid_signature' });
assert.deepEqual(await checkCatalogEndorsementWithKey(signedCatalog, {
  ...catalogOptions, nowMs: catalogNow - 1,
}), { status: 'not_yet_valid' });
const expiringCatalog = signCatalog({
  ...catalogForSignature,
  signature: { ...signatureMetadata, expiresAt: '2026-09-01T00:00:00Z' },
});
assert.deepEqual(await checkCatalogEndorsementWithKey(expiringCatalog, {
  ...catalogOptions, nowMs: Date.parse(expiringCatalog.signature.expiresAt),
}), { status: 'expired' });
const nestedCatalog = signCatalog({
  ...catalogForSignature,
  host: { displayName: 'Another operator', identifier: 'did:example:another-operator' },
  entries: [{ identifier: 'nested', type: 'application/json', data: null,
    trustManifests: [{ contributor: 'did:example:other', signature: { ...signatureMetadata, jws: 'invalid' } }],
  }],
});
assert.deepEqual(await checkCatalogEndorsementWithKey(nestedCatalog, catalogOptions), { status: 'passed' });
assert.deepEqual(await checkCatalogEndorsementWithKey({
  ...signedCatalog, signature: { ...signedCatalog.signature, jws: 'invalid' },
}, catalogOptions), { status: 'invalid_jws' });

const artifactBytes = new TextEncoder().encode('test');
const entry = {
  identifier: 'urn:air:example.com:artifact:one',
  version: '',
  type: 'application/json',
  digest: 'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  url: 'https://example.com/artifact.json',
};
const subject = { identifier: entry.identifier, version: entry.version, type: entry.type, digest: entry.digest };
const metadata = { profile: signatureMetadata.profile, issuedAt: signatureMetadata.issuedAt };
const manifests = [];
for (const representation of ['compact', 'detached', 'flattened']) {
  const manifest = await signTrustManifest(
    { contributor: 'did:example:alice', subject },
    input => createJws(input, representation),
    metadata,
  );
  assert.equal(manifest.signature.jws.split('.')[1], '');
  assert.equal((await checkTrustManifestSignature(manifest, bindingOptions)).status, 'valid');
  assert.equal((await checkEntryEndorsementWithKey(entry, artifactBytes, manifest, bindingOptions)).status, 'passed');
  manifests.push(manifest);
}
const derived = await signTrustManifest({ contributor: 'did:example:alice', subjectSource: { entry } }, createJws, metadata);
assert.deepEqual(derived.subject, subject);
const policyKey = extensionKeys.policyUrls;
assert.equal(policyKey, 'https://ai-catalog.org/extensions/policy-urls');
const policyValue = {
  privacyPolicyUrl: 'https://example.com/privacy',
  termsOfServiceUrl: 'https://example.com/terms',
  future: { values: [null, true, 42, 'retained'] },
};
const parsedPolicyUrls = policyUrlsSchema.safeParse(policyValue);
assert.equal(parsedPolicyUrls.success, true);
assert.deepEqual(parsedPolicyUrls.data, policyValue);
for (const malformedPolicyUrls of [
  null, [], 'not-an-object',
  { ...policyValue, privacyPolicyUrl: 42 },
  { ...policyValue, termsOfServiceUrl: null },
]) {
  assert.equal(policyUrlsSchema.safeParse(malformedPolicyUrls).success, false);
}
const extensionEntry = {
  ...entry,
  extensions: { [policyKey]: policyValue, 'com.example.null': null, 'com.example.unendorsed': true },
};
assert.deepEqual(policyUrlsSchema.parse(extensionEntry.extensions[extensionKeys.policyUrls]), policyValue);
const selectedManifest = await signTrustManifest({
  contributor: 'did:example:alice',
  subjectSource: { entry: extensionEntry, extensionKeys: Object.freeze([policyKey, 'com.example.null', policyKey]) },
}, input => {
  assert.equal(Object.hasOwn(JSON.parse(new TextDecoder().decode(input.payload)), 'subjectSource'), false);
  return createJws(input);
}, metadata);
assert.equal(Object.hasOwn(selectedManifest, 'subjectSource'), false);
assert.equal(Object.hasOwn(extensionEntry, 'trustManifests'), false);
assert.deepEqual({ ...selectedManifest.subject.extensionDigests }, {
  [policyKey]: 'sha256:' + createHash('sha256').update(canonicalizeJsonValueToBytes(policyValue)).digest('hex'),
  'com.example.null': 'sha256:' + createHash('sha256').update('null').digest('hex'),
});
assert.equal((await checkTrustManifestSignature(selectedManifest, bindingOptions)).status, 'valid');
const selectedReport = await checkEntryEndorsementWithKey(extensionEntry, artifactBytes, selectedManifest, bindingOptions);
assert.equal(selectedReport.status, 'passed');
assert.deepEqual({ ...selectedReport.extensionChecks }, {
  [policyKey]: { status: 'match' },
  'com.example.null': { status: 'match' },
});
for (const subjectSource of [{ entry: extensionEntry }, { entry: extensionEntry, extensionKeys: [] }]) {
  const unselectedManifest = await signTrustManifest({ contributor: 'did:example:alice', subjectSource }, createJws, metadata);
  assert.equal(Object.hasOwn(unselectedManifest.subject, 'extensionDigests'), false);
}
let invalidSourceCallbackCalls = 0;
for (const invalidInput of [
  { contributor: 'did:example:alice' },
  { contributor: 'did:example:alice', subject, subjectSource: { entry } },
  { contributor: 'did:example:alice', subjectSource: { entry: { ...entry, digest: undefined } } },
  { contributor: 'did:example:alice', subjectSource: { entry: extensionEntry, extensionKeys: ['com.example.absent'] } },
  { contributor: 'did:example:alice', subjectSource: { entry: extensionEntry, extensionKeys: policyKey } },
]) {
  await assert.rejects(signTrustManifest(invalidInput, input => {
    invalidSourceCallbackCalls += 1;
    return createJws(input);
  }, metadata), TypeError);
}
assert.equal(invalidSourceCallbackCalls, 0);
const nullDigest = await createDigest(null);
const extensionManifest = await signTrustManifest({
  contributor: 'did:example:alice',
  subject: {
    ...subject,
    extensionDigests: {
      [policyKey]: await createDigest(policyValue),
      'com.example.null': nullDigest,
      'com.example.absent': nullDigest,
    },
  },
}, createJws, metadata);
assertValidCatalog({ ...value, entries: [{ ...extensionEntry, trustManifests: [extensionManifest] }] });
const extensionRequest = checkEntryEndorsementWithKey(extensionEntry, artifactBytes, extensionManifest, bindingOptions);
policyValue.privacyPolicyUrl = 'https://example.com/replacement';
const extensionReport = await extensionRequest;
assert.equal(extensionReport.status, 'passed');
assert.deepEqual({ ...extensionReport.extensionChecks }, {
  [policyKey]: { status: 'match' },
  'com.example.null': { status: 'match' },
  'com.example.absent': { status: 'not_in_entry' },
});
assert.equal('value' in extensionReport.extensionChecks[policyKey], false);
const changedExtensionReport = await checkEntryEndorsementWithKey(extensionEntry, artifactBytes, extensionManifest, bindingOptions);
assert.equal(changedExtensionReport.status, 'passed');
assert.deepEqual({ ...changedExtensionReport.extensionChecks }, {
  [policyKey]: { status: 'mismatch' },
  'com.example.null': { status: 'match' },
  'com.example.absent': { status: 'not_in_entry' },
});
const undeclaredExtensionReport = await checkEntryEndorsementWithKey(extensionEntry, artifactBytes, derived, bindingOptions);
assert.equal(undeclaredExtensionReport.status, 'passed');
assert.deepEqual({ ...undeclaredExtensionReport.extensionChecks }, {});
const extensionEvaluations = [
  { ...extensionReport, manifest: extensionManifest, isPublisherEndorsement: false, requestId: 'matched' },
  { ...changedExtensionReport, manifest: extensionManifest, isPublisherEndorsement: false, requestId: 'changed' },
  { ...undeclaredExtensionReport, manifest: derived, isPublisherEndorsement: false, requestId: 'undeclared' },
  { status: 'unsigned', manifest: { contributor: 'did:example:metadata' }, requestId: 'unsigned' },
];
assert.deepEqual(extensionEvaluations.filter(endorsesExtension(policyKey)), [extensionEvaluations[0]]);
assert.equal(extensionEvaluations.find(endorsesExtension(policyKey)), extensionEvaluations[0]);
assert.equal(extensionEvaluations.filter(endorsesExtension(policyKey))[0].manifest.contributor, extensionManifest.contributor);
assert.equal(extensionEvaluations.filter(endorsesExtension(policyKey))[0].requestId, 'matched');
assert.deepEqual(extensionEvaluations.filter(endorsesExtension('com.example.unendorsed')), []);
assert.deepEqual(extensionEvaluations.map(evaluation => endorsesExtension(policyKey)(evaluation)), [true, false, false, false]);
const fixedNow = Date.parse('2026-08-31T00:00:00Z');
assert.equal((await checkEntryEndorsementWithKey(entry, artifactBytes, derived, {
  ...bindingOptions, nowMs: fixedNow, clockToleranceMs: 0,
})).status, 'passed');
assert.equal((await checkEntryEndorsementWithKey(entry, artifactBytes, derived, {
  ...bindingOptions, nowMs: fixedNow - 1, clockToleranceMs: 0,
})).status, 'not_yet_valid');
const expiringManifest = await signTrustManifest({ contributor: 'did:example:alice', subjectSource: { entry } }, createJws, {
  ...metadata, expiresAt: '2026-09-01T00:00:00Z',
});
assert.equal((await checkEntryEndorsementWithKey(entry, artifactBytes, expiringManifest, {
  ...bindingOptions, nowMs: Date.parse('2026-09-01T00:00:00Z'), clockToleranceMs: 0,
})).status, 'expired');
const invalidManifest = await checkEntryEndorsementWithKey(entry, artifactBytes, {
  ...derived, signature: { ...derived.signature, signer: 'did:example:bob' },
}, bindingOptions);
assert.equal(invalidManifest.status, 'invalid_manifest');
assert.ok(invalidManifest.error instanceof CatalogValidationError);
assert.equal(Object.hasOwn(entry, 'trustManifests'), false);
assert.equal(Object.hasOwn(derived.subject, 'url'), false);
const defaultManifest = await signTrustManifest(
  { contributor: 'did:web:example.com', subject },
  input => createJws(input, 'compact', { kid: 'did:web:example.com#release-key' }),
);
assert.equal(defaultManifest.signature.profile, 'did-web-v1');
assert.ok(Number.isFinite(Date.parse(defaultManifest.signature.issuedAt)));
assert.equal(Object.hasOwn(defaultManifest.signature, 'expiresAt'), false);
assert.equal((await checkTrustManifestSignature(defaultManifest, bindingOptions)).status, 'valid');
const defaultEntryManifest = await signTrustManifest(
  { contributor: 'did:web:example.com', subjectSource: { entry } },
  input => createJws(input, 'compact', { kid: 'did:web:example.com#release-key' }),
  { expiresAt: '2100-01-01T00:00:00Z' },
);
assert.equal(defaultEntryManifest.signature.profile, 'did-web-v1');
assert.equal(defaultEntryManifest.signature.expiresAt, '2100-01-01T00:00:00Z');
assert.equal((await checkEntryEndorsementWithKey(entry, artifactBytes, defaultEntryManifest, bindingOptions)).status, 'passed');
const signedEntry = { ...entry, trustManifests: manifests };
assertValidCatalog({ ...value, entries: [signedEntry] });
assertValidCatalog({ ...value, entries: [{ ...entry, trustManifests: [expiringManifest] }] });
const unknownAlgorithm = 'future-256:00';
const futureAlgorithmCatalog = {
  ...value,
  entries: [{ ...entry, digest: unknownAlgorithm, trustManifests: [{
    ...derived, subject: { ...derived.subject, digest: unknownAlgorithm },
  }] }],
};
assertValidCatalog(futureAlgorithmCatalog);
const declarationErrors = {
  ...derived,
  contributor: 'not a URI',
  subject: { ...derived.subject, identifier: 'different artifact' },
  signature: { ...derived.signature, profile: '', issuedAt: 'yesterday', expiresAt: 'earlier' },
  attestations: [{ type: 'example', uri: 'https://example.com/evidence', size: -1, digest: 'sha256:zz' }],
};
const malformedEntry = { ...entry, trustManifests: [declarationErrors] };
const malformedCatalog = { ...value, entries: [malformedEntry, malformedEntry] };
assert.deepEqual(parseCatalog(malformedCatalog), malformedCatalog);
assert.throws(() => assertValidCatalog(malformedCatalog), error =>
  error instanceof CatalogValidationError && error.issues.length > 0,
);
const malformedReport = await checkEntryEndorsements(malformedEntry, artifactBytes);
assert.equal(malformedReport.status, 'checked');
assert.equal(malformedReport.manifests[0].status, 'invalid_manifest');
assert.ok(malformedReport.manifests[0].error instanceof CatalogValidationError);
const excludedMalformed = await checkEntryEndorsements(malformedEntry, artifactBytes, { contributors: [] });
assert.equal(excludedMalformed.status, 'checked');
assert.deepEqual(excludedMalformed.manifests, [{ manifest: declarationErrors, status: 'not_checked' }]);
const malformedAttachments = [
  null,
  { ...derived, signature: { ...derived.signature, issuedAt: 42 } },
];
const mixedAttachments = [...malformedAttachments, derived, {
  contributor: 'did:example:metadata', extensions: { 'example.com': true },
}];
const mixedEntry = { ...entry, trustManifests: mixedAttachments };
assert.throws(() => parseCatalog({ ...value, entries: [mixedEntry] }), CatalogParseError);
assert.equal(aiCatalogSchema.safeParse({ ...value, entries: [mixedEntry] }).success, false);
const isolatedReport = await checkEntryEndorsements(mixedEntry, artifactBytes);
assert.equal(isolatedReport.status, 'checked');
assert.deepEqual(isolatedReport.manifests.map(result => result.status), [
  'invalid_manifest', 'invalid_manifest', 'profile_not_implemented', 'unsigned',
]);
assert.deepEqual(isolatedReport.manifests.map(result => result.manifest), mixedAttachments);
assert.ok(isolatedReport.manifests.slice(0, 2).every(result => result.error instanceof CatalogValidationError));
const excludedRawReport = await checkEntryEndorsements(mixedEntry, artifactBytes, { contributors: [] });
assert.equal(excludedRawReport.status, 'checked');
assert.deepEqual(excludedRawReport.manifests, mixedAttachments.map(manifest => ({ manifest, status: 'not_checked' })));
for (const trustManifests of [malformedAttachments, null, 'invalid']) {
  assert.equal((await checkEntryEndorsementWithKey({ ...entry, trustManifests }, artifactBytes, derived, bindingOptions)).status, 'passed');
}
for (const operation of [
  () => checkEntryEndorsements({ ...entry, identifier: 42 }, artifactBytes),
  () => checkEntryEndorsementWithKey({ ...entry, identifier: 42 }, artifactBytes, derived, bindingOptions),
]) {
  const invalidEntry = await operation();
  assert.equal(invalidEntry.status, 'invalid_entry');
  assert.ok(invalidEntry.error instanceof CatalogParseError);
  assert.ok(invalidEntry.error.issues.length > 0);
}
const malformedJwsManifest = { ...derived, signature: { ...derived.signature, jws: 'not-a-jws' } };
assert.throws(() => assertValidCatalog({
  ...value, entries: [{ ...entry, trustManifests: [malformedJwsManifest] }],
}), CatalogValidationError);
const shortDigest = 'sha256:00';
assert.throws(() => assertValidCatalog({
  ...value, entries: [{ ...entry, digest: shortDigest, trustManifests: [{
    ...derived, subject: { ...derived.subject, digest: shortDigest },
  }] }],
}), CatalogValidationError);
const assessor = 'did:web:auditor.example';
const assessorManifest = await signTrustManifest(
  { contributor: assessor, subjectSource: { entry } },
  input => createJws(input, 'compact', { kid: assessor + '#release-key' }),
);
assertValidCatalog({ ...value, entries: [{ ...entry, trustManifests: [assessorManifest] }] });
const wrongKidHeader = Buffer.from(JSON.stringify({
  alg: 'ES256', typ: 'ai-catalog-trust-manifest+jws', kid: 'did:web:other.example#key',
})).toString('base64url');
const wrongKidManifest = {
  ...assessorManifest,
  signature: { ...assessorManifest.signature, jws: wrongKidHeader + '..' + assessorManifest.signature.jws.split('.')[2] },
};
assert.throws(() => assertValidCatalog({
  ...value, entries: [{ ...entry, trustManifests: [wrongKidManifest] }],
}), CatalogValidationError);
const sharedArtifactFailure = { status: 'artifact_digest_mismatch' };
assert.deepEqual(await checkEntryEndorsements({ ...entry, trustManifests: [malformedJwsManifest] }, new Uint8Array([0])), sharedArtifactFailure);
assert.deepEqual(await checkEntryEndorsementWithKey(entry, new Uint8Array([0]), malformedJwsManifest, bindingOptions), sharedArtifactFailure);
const parsedManifests = parseCatalog({ ...value, entries: [signedEntry] }).entries[0].trustManifests;
const report = await checkEntryEndorsements(signedEntry, artifactBytes);
assert.equal(report.status, 'checked');
assert.deepEqual(report.manifests.map(result => result.manifest), parsedManifests);
assert.ok(report.manifests.every(result => !Object.hasOwn(result, 'index')));
assert.deepEqual(report.manifests.map(result => result.status), ['profile_not_implemented', 'profile_not_implemented', 'profile_not_implemented']);
const uncheckedReport = await checkEntryEndorsements(signedEntry, artifactBytes, { contributors: [], nowMs: fixedNow, clockToleranceMs: 0 });
assert.equal(uncheckedReport.status, 'checked');
assert.deepEqual(uncheckedReport.manifests, parsedManifests.map(manifest => ({ manifest, status: 'not_checked' })));
const publisherOnly = await checkEntryEndorsements(signedEntry, artifactBytes, { contributors: [], alwaysCheckPublisherManifests: true });
assert.equal(publisherOnly.status, 'checked');
assert.deepEqual(publisherOnly.manifests, parsedManifests.map(manifest => ({ manifest, status: 'not_checked' })));
const publisherMetadata = { contributor: 'did:web:example.com', extensions: { 'com.example': true } };
const selectedPublisher = await checkEntryEndorsements({ ...signedEntry, trustManifests: [...manifests, publisherMetadata] }, artifactBytes, {
  contributors: [], alwaysCheckPublisherManifests: true, clockToleranceMs: 0,
});
assert.equal(selectedPublisher.status, 'checked');
assert.deepEqual(selectedPublisher.manifests, [
  ...parsedManifests.map(manifest => ({ manifest, status: 'not_checked' })),
  { manifest: publisherMetadata, status: 'unsigned' },
]);
const inlineEntry = { identifier: 'inline', type: 'application/json', data: null };
assert.deepEqual(await checkEntryEndorsements(inlineEntry), { status: 'checked', manifests: [] });
const inlineSubject = {
  identifier: inlineEntry.identifier,
  type: inlineEntry.type,
  digest: 'sha256:74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b',
};
const inlineManifest = await signTrustManifest({ contributor: 'did:example:alice', subject: inlineSubject }, createJws, metadata);
assert.equal((await checkEntryEndorsementWithKey({ ...inlineEntry, digest: inlineSubject.digest }, inlineManifest, bindingOptions)).status, 'passed');
const unavailablePublisher = await checkEntryEndorsements(inlineEntry, { contributors: [], alwaysCheckPublisherManifests: true });
assert.deepEqual(unavailablePublisher, { status: 'checked', manifests: [] });
const invalidManifestReport = await checkEntryEndorsements({ ...inlineEntry, trustManifests: [{ contributor: 'did:example:alice' }] });
assert.equal(invalidManifestReport.status, 'checked');
assert.equal(invalidManifestReport.manifests[0].status, 'invalid_manifest');
assert.ok(invalidManifestReport.manifests[0].error instanceof CatalogValidationError);
const wrongArtifact = await checkEntryEndorsements({ ...entry, digest: 'sha256:' + '0'.repeat(64) }, artifactBytes, { contributors: [] });
assert.deepEqual(wrongArtifact, { status: 'artifact_digest_mismatch' });
assert.deepEqual(await checkEntryEndorsements({ ...inlineEntry, digest: 'sha256:00' }), { status: 'invalid_digest' });
assert.deepEqual(await checkEntryEndorsements({ ...inlineEntry, digest: 'blake3:00' }), {
  status: 'digest_algorithm_not_implemented', algorithm: 'blake3',
});
await assert.rejects(signTrustManifest({ contributor: 'did:example:alice', subject }, input => ({
  ...createJws(input, 'flattened'), payload: 'different',
}), metadata), TypeError);
for (const property of ['identifier', 'version']) {
  const result = await checkEntryEndorsementWithKey({ ...entry, [property]: 'different' }, artifactBytes, derived, bindingOptions);
  assert.equal(result.status, 'invalid_manifest');
  assert.ok(result.error.issues.some(issue => issue.path.includes(property)));
}
const abortController = new AbortController();
const cancellationReason = new Error('Packed consumer cancellation');
abortController.abort(cancellationReason);
await assert.rejects(checkEntryEndorsements(signedEntry, artifactBytes, { signal: abortController.signal }), error => error === cancellationReason);
`,
  );
  run(node, ['smoke.mjs'], { cwd: consumerDirectory });

  await writeFile(
    join(consumerDirectory, 'catalog-profile-node-smoke.mjs'),
    `import { strict as assert } from 'node:assert';
import { generateKeyPairSync, sign } from 'node:crypto';
import dns from 'node:dns/promises';
import https from 'node:https';
import { readFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';

const cert = await readFile(${JSON.stringify(join(root, 'tests/fixtures/transport-cert.pem'))});
const key = await readFile(${JSON.stringify(join(root, 'tests/fixtures/transport-key.pem'))});
const identity = 'did:web:publisher.example';
const keys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const document = {
  id: identity,
  verificationMethod: [{ id: identity + '#key', type: 'JsonWebKey2020', controller: identity,
    publicKeyJwk: keys.publicKey.export({ format: 'jwk' }) }],
  assertionMethod: ['#key'],
};
const requests = [];
const checkedAddresses = [];
const server = https.createServer({ cert, key }, (request, response) => {
  requests.push(request.url);
  response.setHeader('Content-Type', 'application/did+json');
  if (request.url === '/.well-known/did.json') response.writeHead(302, { Location: '/did-document' }).end();
  else if (request.url === '/did-document') response.end(JSON.stringify(document));
  else response.writeHead(404).end();
});
const nativeLookup = dns.lookup;
const nativeRequest = https.request;
try {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  dns.lookup = async hostname => {
    assert.equal(hostname, 'publisher.example');
    return [{ address: '8.8.8.8', family: 4 }];
  };
  https.request = (url, options) => {
    assert.equal(url.hostname, 'publisher.example');
    const target = new URL(url);
    target.port = String(server.address().port);
    return nativeRequest(target, { ...options, ca: cert,
      lookup(hostname, lookupOptions, callback) {
        options.lookup(hostname, lookupOptions, (error, address, family) => {
          if (error) return callback(error, []);
          checkedAddresses.push(...(Array.isArray(address) ? address.map(item => item.address) : [address]));
          if (Array.isArray(address)) callback(null, [{ address: '127.0.0.1', family: 4 }]);
          else callback(null, '127.0.0.1', family ?? 4);
        });
      },
    });
  };
  syncBuiltinESMExports();
  const sdk = await import(${JSON.stringify(pkg.name)});
  const nowMs = Date.parse('2026-11-20T12:00:00Z');
  const options = { nowMs, clockToleranceMs: 0, resolutionTimeoutMs: 2_000 };
  function signedCatalog(host = { displayName: 'Publisher', identifier: identity }, metadata = {}) {
    const catalog = { specVersion: '0.9', entries: [], ...(host === null ? {} : { host: { displayName: 'Publisher', ...host } }),
      signature: { signer: identity, profile: 'did-web-v1', issuedAt: '2026-11-19T00:00:00Z', ...metadata } };
    const header = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'ai-catalog+jws', kid: identity + '#key' })).toString('base64url');
    const payload = Buffer.from(sdk.createCatalogSignaturePayload(catalog)).toString('base64url');
    const signature = sign('sha256', Buffer.from(header + '.' + payload), {
      key: keys.privateKey, dsaEncoding: 'ieee-p1363',
    }).toString('base64url');
    catalog.signature.jws = header + '..' + signature;
    return catalog;
  }
  const catalog = signedCatalog();
  assert.deepEqual(await sdk.checkCatalogEndorsement(catalog, options), { status: 'passed' });
  const suppliedKey = keys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const beforeContext = requests.length;
  assert.deepEqual(await sdk.checkCatalogEndorsementWithKey(catalog, {
    publicKey: suppliedKey, expectedAlgorithm: 'ES256', nowMs,
  }), { status: 'passed' });
  assert.equal(requests.length, beforeContext);
  for (const [host, status] of [
    [null, 'operator_identifier_missing'],
    [{ identifier: 'did:web:Publisher.example' }, 'operator_mismatch'],
  ]) {
    assert.deepEqual(await sdk.checkCatalogEndorsement(signedCatalog(host), options), { status });
  }
  const missingOperator = signedCatalog(null);
  assert.deepEqual(await sdk.checkCatalogEndorsement({ ...missingOperator, future: true }, options), { status: 'invalid_signature' });
  assert.deepEqual(await sdk.checkCatalogEndorsement(signedCatalog(null, {
    expiresAt: '2026-11-20T00:00:00Z',
  }), options), { status: 'expired' });
  document.assertionMethod = [];
  const unauthorized = await sdk.checkCatalogEndorsement(missingOperator, options);
  assert.equal(unauthorized.status, 'issuer_check_failed');
  assert.ok(unauthorized.error instanceof Error);
  assert.ok(requests.includes('/.well-known/did.json'));
  assert.ok(requests.includes('/did-document'));
  assert.ok(checkedAddresses.length > 0);
  assert.ok(checkedAddresses.every(address => address === '8.8.8.8'));
} finally {
  dns.lookup = nativeLookup;
  https.request = nativeRequest;
  syncBuiltinESMExports();
  server.closeAllConnections();
  if (server.listening) await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
}
`,
  );
  run(node, ['catalog-profile-node-smoke.mjs'], { cwd: consumerDirectory });

  // Resolve with browser conditions in isolation and reject all Node built-ins.
  await writeFile(
    join(consumerDirectory, 'browser-graph-smoke.mjs'),
    `import { strict as assert } from 'node:assert';
import { isBuiltin, registerHooks } from 'node:module';

const hooks = registerHooks({
  resolve(specifier, context, nextResolve) {
    assert.equal(isBuiltin(specifier), false, 'The browser import graph must not depend on ' + specifier);
    return nextResolve(specifier, { ...context, conditions: context.conditions.filter(condition => condition !== 'node') });
  },
});
const nativeFetch = globalThis.fetch;
try {
  const core = await import(${JSON.stringify(pkg.name)});
  const catalog = core.parseCatalog({
    specVersion: '0.9',
    entries: [{ identifier: 'inline', type: 'application/json', data: null }],
  });
  core.assertValidCatalog(catalog);
  assert.equal(core.safeParseCatalogJson(JSON.stringify(catalog)).success, true);
  assert.equal(catalog.entries.filter(core.isCatalogEntryWithData).length, 1);
  assert.equal(catalog.entries.filter(core.isEntryType('application/json')).length, 1);
  assert.equal(core.isEntryType(catalog.entries[0], 'application/json'), true);
  assert.equal(core.isNotEntryType(catalog.entries[0], core.entryTypes.aiCatalog), true);
  assert.equal(catalog.entries.filter(core.isNotEntryType(core.entryTypes.aiCatalog)).length, 1);
  const identity = 'did:web:publisher.example';
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', keys.publicKey);
  const requests = [];
  globalThis.fetch = async url => {
    requests.push(String(url));
    assert.equal(String(url), 'https://publisher.example/.well-known/did.json');
    return Response.json({ id: identity, assertionMethod: ['#key'], verificationMethod: [{
      id: identity + '#key', type: 'JsonWebKey2020', controller: identity, publicKeyJwk,
    }] });
  };
  const root = { ...catalog, host: { displayName: 'Publisher', identifier: identity }, signature: {
    signer: identity, profile: 'did-web-v1', issuedAt: '2026-11-19T00:00:00Z',
  } };
  const base64url = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  const header = base64url(new TextEncoder().encode(JSON.stringify({ alg: 'ES256', typ: 'ai-catalog+jws', kid: identity + '#key' })));
  const payload = base64url(core.createCatalogSignaturePayload(root));
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey,
    new TextEncoder().encode(header + '.' + payload));
  root.signature.jws = header + '..' + base64url(new Uint8Array(signature));
  const nowMs = Date.parse('2026-11-20T12:00:00Z');
  assert.deepEqual(await core.checkCatalogEndorsementWithKey(root, {
    publicKey: keys.publicKey, expectedAlgorithm: 'ES256', nowMs,
  }), { status: 'passed' });
  assert.deepEqual(requests, []);
  assert.deepEqual(await core.checkCatalogEndorsement(root, { nowMs }), { status: 'passed' });
  assert.deepEqual(requests, ['https://publisher.example/.well-known/did.json']);
} finally {
  globalThis.fetch = nativeFetch;
  hooks.deregister();
}
`,
  );
  run(node, ['browser-graph-smoke.mjs'], { cwd: consumerDirectory });

  const cryptoKeyTypeChecks = `type SDKCryptoKey = SignatureCheckOptions['publicKey'];
declare const sdkAnnotatedKey: SDKCryptoKey;
// @ts-expect-error Native key kinds retain their recognized literal values.
const invalidKeyKind: SDKCryptoKey = { ...sdkAnnotatedKey, type: 'publci' };
// @ts-expect-error Unknown key usages must not be accepted.
const invalidKeyUsage: SDKCryptoKey = { ...sdkAnnotatedKey, usages: ['verfiy'] };
// @ts-expect-error Native key algorithms require a string name.
const invalidKeyAlgorithm: SDKCryptoKey = { ...sdkAnnotatedKey, algorithm: { name: 1 } };
const readonlyUsages: readonly ['verify'] = ['verify'];
// @ts-expect-error Native usages are mutable arrays, not readonly arrays.
const invalidReadonlyUsages: SDKCryptoKey = { ...sdkAnnotatedKey, usages: readonlyUsages };
// @ts-expect-error Native key properties remain readonly.
sdkAnnotatedKey.type = 'public';
// @ts-expect-error The native usages property remains readonly.
sdkAnnotatedKey.usages = ['verify'];
sdkAnnotatedKey.usages.push('verify');
`;
  const nativeCryptoKeyTypeChecks = `type NativeCryptoKey = Parameters<typeof globalThis.crypto.subtle.verify>[1];
type Equal<Left, Right> = (<Value>() => Value extends Left ? 1 : 2) extends
  (<Value>() => Value extends Right ? 1 : 2) ? true : false;
type Assert<Value extends true> = Value;
type ExactNativeCryptoKey = Assert<Equal<SignatureCheckOptions['publicKey'], NativeCryptoKey>>;
declare const nativeAnnotatedKey: SignatureCheckOptions['publicKey'];
crypto.subtle.exportKey('jwk', nativeAnnotatedKey);
`;

  await writeFile(
    join(consumerDirectory, 'core-consumer.ts'),
    `import {
  type AICatalog,
  type CatalogEntryWithData,
  type CatalogEntryWithUrl,
  type CatalogIssue,
  type SignatureCheckOptions,
  CatalogParseError,
  CatalogValidationError,
  assertValidCatalog,
  configure,
  createDigest,
  checkDigest,
  checkCatalogSignature,
  checkCatalogEndorsement,
  checkCatalogEndorsementWithKey,
  discoverCatalog,
  loadCatalogFromEntry,
  entryTypes,
  isCatalogEntryWithData,
  isCatalogEntryWithUrl,
  isEntryType,
  isNotEntryType,
  mediaTypes,
  parseCatalog,
  safeParseCatalogJson,
} from '${pkg.name}';

const key = {} as CryptoKey;
configure({ requirePublicAccessHeaders: true });
const digest: Promise<string> = createDigest(new Uint8Array());
const digestCheck = checkDigest(null, 'sha256:' + '0'.repeat(64));
const signatureCheck = checkCatalogSignature({ specVersion: '0.9', entries: [] }, { publicKey: key, expectedAlgorithm: 'ES256' });
const rootCheck = checkCatalogEndorsement({ specVersion: '0.9', entries: [] });
const rootKeyCheck = checkCatalogEndorsementWithKey({ specVersion: '0.9', entries: [] }, { publicKey: key, expectedAlgorithm: 'ES256' });
void rootCheck; void rootKeyCheck;
${cryptoKeyTypeChecks}
${nativeCryptoKeyTypeChecks}
const discovery = discoverCatalog('https://example.com/', { strategy: 'well-known' });
const loaded = loadCatalogFromEntry({ identifier: 'nested', type: 'application/ai-catalog+json', data: { specVersion: '0.9', entries: [] } });
void digest; void digestCheck; void signatureCheck; void discovery; void loaded;
const authored: AICatalog = { specVersion: '0.9', entries: [] };
const parsed: AICatalog = parseCatalog(authored);
const candidate: unknown = parsed;
assertValidCatalog(candidate);
const asserted: AICatalog = candidate;
const dataEntries: CatalogEntryWithData[] = parsed.entries.filter(isCatalogEntryWithData);
const urlEntries: CatalogEntryWithUrl[] = parsed.entries.filter(isCatalogEntryWithUrl);
const selected = parsed.entries.filter(isEntryType(mediaTypes.a2aAgentCard));
parsed.entries.filter(isEntryType(entryTypes.agentPlugin));
const nonCatalogEntries = parsed.entries.filter(isNotEntryType(entryTypes.aiCatalog));
for (const entry of parsed.entries) {
  const notCatalog: boolean = isNotEntryType(entry, entryTypes.aiCatalog);
  if (isEntryType(entry, mediaTypes.a2aAgentCard)) {
    const exactType: typeof mediaTypes.a2aAgentCard = entry.type;
    void exactType;
  }
  void notCatalog;
}
void nonCatalogEntries;
const result = safeParseCatalogJson(JSON.stringify(authored));
if (!result.success) {
  const diagnostic: CatalogParseError = result.error;
  const issues: readonly CatalogIssue[] = diagnostic.issues;
  void issues;
}
const validationDiagnostic = {} as CatalogValidationError;
const validationIssues: readonly CatalogIssue[] = validationDiagnostic.issues;
// @ts-expect-error Core declarations must not introduce Node.js ambient types.
type NodeBuffer = Buffer;
// @ts-expect-error Core declarations must not introduce the Node.js namespace.
type NodeEnvironment = NodeJS.ProcessEnv;
void asserted; void dataEntries; void urlEntries; void selected; void validationIssues;
`,
  );
  await writeFile(
    join(consumerDirectory, 'tsconfig.core.json'),
    JSON.stringify(
      {
        compilerOptions: {
          target: 'ES2022',
          module: 'NodeNext',
          moduleResolution: 'NodeNext',
          lib: ['ES2022', 'DOM'],
          types: [],
          strict: true,
          exactOptionalPropertyTypes: true,
          skipLibCheck: false,
          noEmit: true,
        },
        include: ['core-consumer.ts'],
      },
      null,
      2,
    ),
  );
  for (const compiler of ['typescript', 'typescript-5-5']) {
    run(node, [join(root, 'node_modules', compiler, 'bin', 'tsc'), '-p', 'tsconfig.core.json'], {
      cwd: consumerDirectory,
    });
  }

  await writeFile(
    join(consumerDirectory, 'consumer.ts'),
    `import { createPublicKey } from 'node:crypto';
import {
  type AICatalog,
  type CatalogEntryWithData,
  type CatalogEntryWithUrl,
  type HostInfo,
  type JsonValue,
  type PolicyUrls,
  type ParseResult,
  type Signature,
  type SignedTrustManifest,
  type TrustManifest,
  type TrustManifestEvaluation,
  type TrustSubject,
  entryTypes,
  extensionKeys,
  isCatalogEntryWithData,
  isCatalogEntryWithUrl,
  isEntryType,
  isNotEntryType,
  mediaTypes,
  safeParseCatalog,
  assertValidCatalog,
  CatalogValidationError,
  CatalogParseError,
  type CatalogIssue,
} from '${pkg.name}';
import { aiCatalogSchema, policyUrlsSchema } from '${pkg.name}/zod';
import { aiCatalogJsonSchema, type JsonSchema } from '${pkg.name}/json-schema';
import {
  discoverCatalog,
  type DiscoverCatalogOptions,
  type CatalogDiscoveryResult,
  configure,
  type SDKConfiguration,
} from '${pkg.name}';
// @ts-expect-error Platform-specific public subpaths are not exported.
import {} from '${pkg.name}/node';
// @ts-expect-error Internal operational modules are not public subpaths.
import {} from '${pkg.name}/discovery';
// @ts-expect-error Internal operational modules are not public subpaths.
import {} from '${pkg.name}/verification';
import {
  canonicalizeJsonValueToBytes,
  checkEntryEndorsements,
  checkEntryEndorsementWithKey,
  checkCatalogEndorsement,
  checkCatalogEndorsementWithKey,
  checkCatalogSignature,
  checkDigest,
  checkTrustManifestSignature,
  createDigest,
  createCatalogSignaturePayload,
  createTrustManifestSignaturePayload,
  endorsesExtension,
  signTrustManifest,
  DigestAlgorithmUnavailableError,
  type DigestAlgorithm,
  type DigestCheckResult,
  type ExtensionCheckResult,
  type EntryEndorsementWithKeyCheckOptions,
  type EntryEndorsementWithKeyCheckResult,
  type EntryEndorsementsCheckOptions,
  type EntryEndorsementsCheckResult,
  type CatalogEndorsementCheckOptions,
  type CatalogEndorsementCheckResult,
  type CatalogEndorsementWithKeyCheckOptions,
  type CatalogEndorsementWithKeyCheckResult,
  type SignatureCheckOptions,
  type SignatureCheckResult,
  type TrustManifestContent,
  type TrustManifestWithSubjectSource,
  type UnsignedTrustManifest,
  type TrustManifestSignatureMetadata,
  type TrustManifestSigningInput,
  type TrustManifestSigner,
  type JwsSigningResult,
} from '${pkg.name}';
import rawSchema from '${pkg.name}/schema/ai-catalog.schema.json' with { type: 'json' };
import * as sdk from '${pkg.name}';

const authored: AICatalog = { specVersion: '0.9', entries: [] };
const loaderOptions: import('${pkg.name}').LoadCatalogFromEntryOptions = {
  baseUrl: 'https://example.com/root.json', signal: new AbortController().signal,
  resourceTimeoutMs: 120_000, maxResponseBytes: 64 * 1024 * 1024,
};
async function checkUrlCatalog(entry: CatalogEntryWithUrl) {
  const loaded: import('${pkg.name}').UrlCatalogLoadResult =
    await sdk.loadCatalogFromEntry(entry, loaderOptions);
  if (loaded.status === 'found') {
    const bytes: Uint8Array = loaded.bytes;
    const url: string = loaded.url;
    const catalog: AICatalog = loaded.catalog;
    await checkEntryEndorsements(entry, bytes);
    void url; void catalog;
  }
}
async function checkInlineCatalog(entry: CatalogEntryWithData) {
  const loaded: import('${pkg.name}').InlineCatalogLoadResult =
    await sdk.loadCatalogFromEntry(entry);
  if (loaded.status === 'found') {
    const catalog: AICatalog = loaded.catalog;
    const url: string | undefined = loaded.url;
    // @ts-expect-error Inline catalogs have no fetched body bytes.
    loaded.bytes;
    await checkEntryEndorsements(entry);
    void catalog; void url;
  }
}
async function loadEitherCatalog(entry: import('${pkg.name}').CatalogEntry) {
  const loaded: import('${pkg.name}').CatalogLoadResult =
    await sdk.loadCatalogFromEntry(entry, loaderOptions);
  if (loaded.status === 'found') {
    const url: string | undefined = loaded.url;
    void url;
  }
  return loaded;
}
void checkUrlCatalog; void checkInlineCatalog; void loadEitherCatalog;
const configuration: SDKConfiguration = { requirePublicAccessHeaders: true };
configure(configuration);
// @ts-expect-error Response contract checking is configured application-wide.
discoverCatalog('https://example.com/', { requirePublicAccessHeaders: true });
const discoveryOptions: DiscoverCatalogOptions = {
  strategy: 'well-known',
  signal: new AbortController().signal,
  resourceTimeoutMs: 120_000,
  maxResponseBytes: 64 * 1024 * 1024,
};
const discovery: Promise<CatalogDiscoveryResult> = discoverCatalog('https://example.com/', discoveryOptions);
const defaultDiscovery: Promise<CatalogDiscoveryResult> = discoverCatalog('https://example.com/');
// @ts-expect-error Discovery accepts URL strings, not URL objects.
discoverCatalog(new URL('https://example.com/'));
// @ts-expect-error Discovery owns its transport rather than accepting a fetch implementation.
discoverCatalog('https://example.com/', { fetch: globalThis.fetch });
const discoveryResults: CatalogDiscoveryResult[] = [
  { status: 'found', catalog: authored, url: 'https://example.com/catalog.json' },
  { status: 'not_found' },
  { status: 'invalid_catalog', url: 'https://example.com/catalog.json', error: {} as CatalogParseError },
  { status: 'fetch_failed', url: 'https://example.com/', error: new Error('Unavailable') },
];
for (const discoveryResult of discoveryResults) {
  // @ts-expect-error A catalog is only available after narrowing to found.
  const catalogWithoutNarrowing: AICatalog = discoveryResult.catalog;
  switch (discoveryResult.status) {
    case 'found': {
      const catalog: AICatalog = discoveryResult.catalog;
      const url: string = discoveryResult.url;
      // @ts-expect-error Successful discovery has no failure diagnostic.
      discoveryResult.error;
      void catalog; void url;
      break;
    }
    case 'not_found':
      // @ts-expect-error Not finding a catalog has no catalog URL.
      discoveryResult.url;
      break;
    case 'invalid_catalog': {
      const diagnostic: CatalogParseError = discoveryResult.error;
      const issues: readonly CatalogIssue[] = diagnostic.issues;
      const url: string = discoveryResult.url;
      void diagnostic; void issues; void url;
      break;
    }
    case 'fetch_failed': {
      const diagnostic: Error = discoveryResult.error;
      const url: string = discoveryResult.url;
      void diagnostic; void url;
      break;
    }
    default: {
      const exhaustive: never = discoveryResult;
      void exhaustive;
    }
  }
  void catalogWithoutNarrowing;
}
void discovery; void defaultDiscovery;
const candidate: unknown = authored;
assertValidCatalog(candidate);
const assertedCatalog: AICatalog = candidate;
// @ts-expect-error Assertions do not return the catalog for serialization.
const assertionResult: AICatalog = assertValidCatalog(authored);
const validationDiagnostic = {} as CatalogValidationError;
const validationIssues: readonly CatalogIssue[] = validationDiagnostic.issues;
const authoredHost: HostInfo = {
  displayName: 'Example',
  // @ts-expect-error Host Trust Manifests are not a recognized authoring field.
  trustManifest: {},
};
const subject: TrustSubject = {
  identifier: 'example-artifact', version: '', type: 'application/example', digest: 'sha256:${'a'.repeat(64)}',
  extensionDigests: { 'com.example.capabilities': 'sha256:${'b'.repeat(64)}' },
};
// @ts-expect-error Extension digest declarations are strings, not arbitrary JSON.
const invalidExtensionSubject: TrustSubject = { ...subject, extensionDigests: { 'com.example.capabilities': 42 } };
void invalidExtensionSubject;
// @ts-expect-error A Trust Subject requires its artifact identifier.
const subjectWithoutIdentifier: TrustSubject = { type: subject.type, digest: subject.digest };
const subjectWithoutVersion: TrustSubject = { identifier: subject.identifier, type: subject.type, digest: subject.digest };
const result: ParseResult<AICatalog> = safeParseCatalog(authored);
const predicate = isEntryType(mediaTypes.a2aAgentCard);
const pluginPredicate = isEntryType(entryTypes.agentPlugin);
authored.entries.filter(predicate);
const pluginEntries = authored.entries.filter(pluginPredicate);
const pluginType:
  | typeof mediaTypes.agentPluginZip
  | typeof mediaTypes.agentPluginGzip
  | undefined = pluginEntries[0]?.type;
authored.entries.filter(predicate).filter(isCatalogEntryWithData);
authored.entries.filter(isCatalogEntryWithData).filter(predicate);
authored.entries.filter(predicate).filter(isCatalogEntryWithUrl);
authored.entries.filter(isCatalogEntryWithUrl).filter(predicate);
const entriesWithData: CatalogEntryWithData[] = authored.entries.filter(isCatalogEntryWithData);
const entriesWithUrl: CatalogEntryWithUrl[] = authored.entries.filter(isCatalogEntryWithUrl);
aiCatalogSchema.parse(authored);
const schema: JsonSchema = aiCatalogJsonSchema;
const pendingDigest: Promise<string> = createDigest(new Uint8Array());
const pendingDigestCheck: Promise<DigestCheckResult> = checkDigest(null, 'sha256:' + '0'.repeat(64));
void pendingDigest; void pendingDigestCheck;
const digestResult: DigestCheckResult = await checkDigest(new Uint8Array(), 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
const canonicalBytes: Uint8Array = canonicalizeJsonValueToBytes({ b: 2, a: 1 });
const metadata = { profile: 'custom-v1', issuedAt: '2026-08-31T00:00:00Z' } satisfies TrustManifestSignatureMetadata;
const expiryMetadata: TrustManifestSignatureMetadata = { expiresAt: '2100-01-01T00:00:00Z' };
const digestAlgorithm: DigestAlgorithm = 'sha384';
const generatedDigest: string = await createDigest(new Uint8Array(), digestAlgorithm);
const jsonDigest: string = await createDigest({ b: 2, a: 1 });
const unionDigest: string = await createDigest({} as Uint8Array | JsonValue);
const jsonDigestResult: DigestCheckResult = await checkDigest({} as JsonValue, jsonDigest);
const stringDigestResult: DigestCheckResult = await checkDigest('abc', jsonDigest);
const nullDigestResult: DigestCheckResult = await checkDigest(null, jsonDigest);
const unionDigestResult: DigestCheckResult = await checkDigest({} as Uint8Array | JsonValue, jsonDigest);
// @ts-expect-error Only Uint8Array byte views and JSON values are accepted.
checkDigest(new Uint16Array(), jsonDigest);
// @ts-expect-error The expected digest must be a string.
checkDigest(null, 123);
// @ts-expect-error Digest creation supports the SDK's implemented algorithms.
createDigest(new Uint8Array(), 'md5');
const signature: Signature = { ...metadata, signer: 'did:example:alice', jws: 'protected..signature' };
// @ts-expect-error A completed Signature requires jws.
const incompleteSignature: Signature = { ...metadata, signer: 'did:example:alice' };
const trustManifest: TrustManifest = { contributor: 'did:example:alice', subject, signature };
const signaturePayload: Uint8Array = createTrustManifestSignaturePayload(trustManifest);
const presigningPayload: Uint8Array = createTrustManifestSignaturePayload({ ...trustManifest, signature: { ...metadata, signer: trustManifest.contributor } });
const catalogSignaturePayload: Uint8Array = createCatalogSignaturePayload({ ...authored, signature: { ...metadata, signer: trustManifest.contributor } });
const signaturePublicKey = createPublicKey({
  key: { kty: 'EC', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0' },
  format: 'jwk',
}).toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
const signatureOptions: SignatureCheckOptions = { publicKey: signaturePublicKey, expectedAlgorithm: 'ES256' };
${cryptoKeyTypeChecks}
const signatureCheck: Promise<SignatureCheckResult> = checkTrustManifestSignature(trustManifest, signatureOptions);
const catalogSignatureCheck: Promise<SignatureCheckResult> = checkCatalogSignature(authored, signatureOptions);
const catalogKeyOptions: CatalogEndorsementWithKeyCheckOptions = {
  ...signatureOptions, nowMs: 0, clockToleranceMs: 0,
};
const catalogOptions: CatalogEndorsementCheckOptions = {
  nowMs: 0, clockToleranceMs: 0, signal: new AbortController().signal,
  resolutionTimeoutMs: 2_000, maxResponseBytes: 4096,
};
const contextualCatalog: Promise<CatalogEndorsementWithKeyCheckResult> = checkCatalogEndorsementWithKey(authored, catalogKeyOptions);
const automaticCatalog: Promise<CatalogEndorsementCheckResult> = checkCatalogEndorsement(authored, catalogOptions);
const defaultCatalog: Promise<CatalogEndorsementCheckResult> = checkCatalogEndorsement(authored);
// @ts-expect-error Contextual catalog checks require an explicit key and algorithm.
checkCatalogEndorsementWithKey(authored, { nowMs: 0 });
// @ts-expect-error Automatic catalog authentication resolves its own key.
checkCatalogEndorsement(authored, { publicKey: signaturePublicKey });
// @ts-expect-error Root catalog authentication has no contributor selection.
checkCatalogEndorsement(authored, { contributors: [] });
// @ts-expect-error Supplied-key checks have no network configuration.
const catalogNetworkOption: CatalogEndorsementWithKeyCheckOptions = { ...catalogKeyOptions, resolutionTimeoutMs: 2_000 };
function inspectCatalogResult(result: CatalogEndorsementCheckResult) {
  if (result.status === 'passed') {
    const passed: { status: 'passed' } = result;
    // @ts-expect-error Root success has no operator-attribution Boolean.
    result.isOperatorEndorsement;
    // @ts-expect-error Root success has no publisher-attribution Boolean.
    result.isPublisherEndorsement;
    // @ts-expect-error Root checks do not report independent entry endorsements.
    result.manifests;
    void passed;
  } else if (result.status === 'invalid_catalog') {
    const diagnostic: CatalogParseError | CatalogValidationError = result.error;
    const issues: readonly CatalogIssue[] = diagnostic.issues;
    void issues;
  } else if (result.status === 'profile_check_failed' || result.status === 'issuer_check_failed') {
    const diagnostic: Error = result.error;
    void diagnostic;
  } else if (result.status === 'profile_not_implemented') {
    const profile: string = result.profile;
    void profile;
  } else if (result.status === 'algorithm_mismatch') {
    const algorithm: string = result.algorithm;
    void algorithm;
  } else if (result.status === 'operator_identifier_missing' || result.status === 'operator_mismatch') {
    // @ts-expect-error Authenticated operator-policy outcomes have no error wrapper.
    result.error;
  }
}
function inspectContextualCatalogResult(result: CatalogEndorsementWithKeyCheckResult) {
  if (result.status === 'passed') {
    // @ts-expect-error Supplied keys do not assert catalog-operator identity.
    result.isOperatorEndorsement;
    // @ts-expect-error Root contextual checks do not return extension reports.
    result.extensionChecks;
  } else if (result.status === 'invalid_catalog') {
    const diagnostic: CatalogParseError | CatalogValidationError = result.error;
    void diagnostic;
  }
}
// @ts-expect-error Supplied-key results do not include operator-policy outcomes.
const contextualOperatorResult: CatalogEndorsementWithKeyCheckResult = { status: 'operator_mismatch' };
void contextualCatalog; void automaticCatalog; void defaultCatalog; void catalogNetworkOption;
void inspectCatalogResult; void inspectContextualCatalogResult; void contextualOperatorResult;
const entryWithData: CatalogEntryWithData = { identifier: subject.identifier, type: subject.type, digest: subject.digest, data: null, trustManifests: [trustManifest] };
const entryWithUrl: CatalogEntryWithUrl = { identifier: subject.identifier, version: '', type: subject.type, digest: subject.digest, url: 'https://example.com/artifact', trustManifests: [trustManifest] };
const manifestOptions: EntryEndorsementWithKeyCheckOptions = {
  ...signatureOptions, nowMs: Date.parse('2026-08-31T00:00:00Z'), clockToleranceMs: 0,
};
// @ts-expect-error Contextual checks always evaluate every declared extension digest.
const invalidManifestExtensionSelection: EntryEndorsementWithKeyCheckOptions = { ...manifestOptions, extensionKeys: [] };
const dataBindingCheck: Promise<EntryEndorsementWithKeyCheckResult> = checkEntryEndorsementWithKey(entryWithData, trustManifest, manifestOptions);
const urlBindingCheck: Promise<EntryEndorsementWithKeyCheckResult> = checkEntryEndorsementWithKey(entryWithUrl, new Uint8Array(), trustManifest, manifestOptions);
const unionEntry = authored.entries[0];
const unionBindingCheck = unionEntry === undefined ? undefined : isCatalogEntryWithData(unionEntry)
  ? checkEntryEndorsementWithKey(unionEntry, trustManifest, signatureOptions)
  : checkEntryEndorsementWithKey(unionEntry, new Uint8Array(), trustManifest, signatureOptions);
// @ts-expect-error Entries with url require explicit artifact bytes.
checkEntryEndorsementWithKey(entryWithUrl, trustManifest, signatureOptions);
// @ts-expect-error Entries with data do not accept separate artifact bytes.
checkEntryEndorsementWithKey(entryWithData, new Uint8Array(), trustManifest, signatureOptions);
const options: EntryEndorsementsCheckOptions = {
  contributors: ['did:example:alice'], alwaysCheckPublisherManifests: true, clockToleranceMs: 0, nowMs: 0,
  signal: new AbortController().signal, resolutionTimeoutMs: 60_000, maxResponseBytes: 16 * 1024 * 1024,
};
// @ts-expect-error Contextual checks always evaluate every declared extension digest.
const invalidEntryExtensionSelection: EntryEndorsementsCheckOptions = { ...options, extensionKeys: [] };
const dataCheck: Promise<EntryEndorsementsCheckResult> = checkEntryEndorsements(entryWithData);
const configuredDataCheck: Promise<EntryEndorsementsCheckResult> = checkEntryEndorsements(entryWithData, options);
const urlCheck: Promise<EntryEndorsementsCheckResult> = checkEntryEndorsements(entryWithUrl, new Uint8Array());
const configuredUrlCheck: Promise<EntryEndorsementsCheckResult> = checkEntryEndorsements(entryWithUrl, new Uint8Array(), options);
// @ts-expect-error Entries with url require explicit artifact bytes.
checkEntryEndorsements(entryWithUrl, options);
// @ts-expect-error Entries with data do not accept separate artifact bytes.
checkEntryEndorsements(entryWithData, new Uint8Array(), options);
// @ts-expect-error Automatic verification selects its own keys.
checkEntryEndorsements(entryWithData, { publicKey: signaturePublicKey });
const authoredPolicyUrls: PolicyUrls = {
  privacyPolicyUrl: 'https://example.com/privacy', termsOfServiceUrl: 'https://example.com/terms',
};
const parsedPolicyUrls: PolicyUrls = policyUrlsSchema.parse(authoredPolicyUrls);
const optionalPrivacyPolicyUrl: string | undefined = parsedPolicyUrls.privacyPolicyUrl;
// @ts-expect-error Known policy URL fields must be strings.
const invalidPolicyUrls: PolicyUrls = { termsOfServiceUrl: 42 };
void optionalPrivacyPolicyUrl; void invalidPolicyUrls;
async function readPublisherPolicyUrls(entryWithUrl: CatalogEntryWithUrl, artifactBytes: Uint8Array) {
  const policyUrlsKey: 'https://ai-catalog.org/extensions/policy-urls' = extensionKeys.policyUrls;
  const parsedPolicyUrls = policyUrlsSchema.safeParse(
    entryWithUrl.extensions?.[policyUrlsKey],
  );
  const report = await checkEntryEndorsements(entryWithUrl, artifactBytes);

  if (parsedPolicyUrls.success && report.status === 'checked') {
    const policyUrlsEndorsements = report.manifests.filter(
      endorsesExtension(policyUrlsKey),
    );

    if (policyUrlsEndorsements.some(endorsement => endorsement.isPublisherEndorsement)) {
      console.log(parsedPolicyUrls.data);
    }
  }
}
void readPublisherPolicyUrls;
function checkStandaloneExtensionResult(evaluation: TrustManifestEvaluation) {
  const predicate = endorsesExtension(extensionKeys.policyUrls);
  const matches: boolean = predicate(evaluation);
  if (predicate(evaluation)) {
    // @ts-expect-error Standalone calls return boolean without narrowing the evaluation.
    evaluation.isPublisherEndorsement;
    if (evaluation.status === 'passed') {
      const publisher: boolean = evaluation.isPublisherEndorsement;
      void publisher;
    }
  } else {
    // @ts-expect-error Standalone calls return boolean without narrowing the evaluation.
    evaluation.isPublisherEndorsement;
    if (evaluation.status === 'passed') {
      const publisher: boolean = evaluation.isPublisherEndorsement;
      void publisher;
    }
  }
  void matches;
}
void checkStandaloneExtensionResult;
const manifestReport = {} as EntryEndorsementWithKeyCheckResult;
if (manifestReport.status === 'passed') {
  const extension: ExtensionCheckResult | undefined = manifestReport.extensionChecks['example.com'];
  if (extension?.status === 'match') {
    // @ts-expect-error Matching extension checks do not expose the extension value.
    extension.value;
  } else if (extension !== undefined) {
    // @ts-expect-error Extension checks do not expose the extension value.
    extension.value;
  }
} else {
  // @ts-expect-error Nonpassing endorsements have no extension authentication report.
  manifestReport.extensionChecks;
}
// @ts-expect-error Every declared extension digest is checked in a passing manifest.
const uncheckedExtension: ExtensionCheckResult = { status: 'not_checked' };
// @ts-expect-error Undeclared extension keys have no result.
const undeclaredExtension: ExtensionCheckResult = { status: 'not_in_manifest' };
void invalidManifestExtensionSelection; void invalidEntryExtensionSelection;
void uncheckedExtension; void undeclaredExtension;
if (manifestReport.status === 'invalid_manifest') {
  const validationError: CatalogValidationError = manifestReport.error;
  void validationError;
}
// @ts-expect-error Signature failures are direct statuses, not nested wrappers.
manifestReport.signatureResult;
// @ts-expect-error Binding failures are direct statuses, not nested wrappers.
manifestReport.subjectResult;
if (manifestReport.status === 'digest_algorithm_not_implemented' || manifestReport.status === 'algorithm_mismatch') {
  const algorithm: string = manifestReport.algorithm;
  void algorithm;
}
const report = {} as EntryEndorsementsCheckResult;
if (report.status === 'checked') {
  const policyUrlsKey = extensionKeys.policyUrls;
  report.manifests.filter(endorsesExtension(policyUrlsKey)).map(endorsement => {
    const publisher: boolean = endorsement.isPublisherEndorsement;
    const contributor: string = endorsement.manifest.contributor;
    void publisher; void contributor;
  });
  const firstEndorsement = report.manifests
    .map(evaluation => ({ ...evaluation, requestId: 'request-1', context: { attempt: 1 } }))
    .find(endorsesExtension(policyUrlsKey));
  if (firstEndorsement !== undefined) {
    const publisher: boolean = firstEndorsement.isPublisherEndorsement;
    const contributor: string = firstEndorsement.manifest.contributor;
    const requestId: string = firstEndorsement.requestId;
    const attempt: number = firstEndorsement.context.attempt;
    void publisher; void contributor; void requestId; void attempt;
  }
  report.manifests
    .map(evaluation => ({ ...evaluation, requestId: 'request-1', context: { attempt: 1 } }))
    .filter(endorsesExtension(policyUrlsKey))
    .map(endorsement => {
      const publisher: boolean = endorsement.isPublisherEndorsement;
      const contributor: string = endorsement.manifest.contributor;
      const requestId: string = endorsement.requestId;
      const attempt: number = endorsement.context.attempt;
      void publisher; void contributor; void requestId; void attempt;
    });
  const uncheckedManifests: JsonValue[] = report.manifests
    .filter(evaluation => evaluation.status === 'not_checked')
    .map(evaluation => evaluation.manifest);
  void uncheckedManifests;
  for (const evaluation of report.manifests) {
    // @ts-expect-error Evaluations correspond to input positions without an index field.
    evaluation.index;
    // @ts-expect-error Unvalidated or excluded manifest values require narrowing.
    const manifestWithoutNarrowing: TrustManifest = evaluation.manifest;
    if (evaluation.status === 'passed') {
      const manifest: TrustManifest = evaluation.manifest;
      const publisher: boolean = evaluation.isPublisherEndorsement;
      const extension: ExtensionCheckResult | undefined = evaluation.extensionChecks['example.com'];
      if (extension?.status === 'match') {
        // @ts-expect-error Matching extension checks do not expose the extension value.
        extension.value;
      }
      void manifest; void publisher;
    } else {
      // @ts-expect-error Failed evaluations do not assert a publisher relationship.
      evaluation.isPublisherEndorsement;
      // @ts-expect-error Only passing evaluations expose extension checks.
      evaluation.extensionChecks;
    }
    if (evaluation.status === 'profile_check_failed' || evaluation.status === 'issuer_check_failed') {
      const diagnostic: Error = evaluation.error;
      void diagnostic;
    }
    if (evaluation.status === 'invalid_manifest') {
      const rawInvalidManifest: JsonValue = evaluation.manifest;
      // @ts-expect-error A structurally invalid manifest may be any JSON value.
      const invalidManifest: TrustManifest = evaluation.manifest;
      void rawInvalidManifest; void invalidManifest;
    }
    void manifestWithoutNarrowing;
  }
} else if (report.status === 'digest_algorithm_not_implemented') {
  const algorithm: string = report.algorithm;
  void algorithm;
} else if (report.status === 'artifact_digest_mismatch' || report.status === 'invalid_digest') {
  // @ts-expect-error Entry digest failures do not have a nested digestResult.
  report.digestResult;
}
const callback: TrustManifestSigner = ({ payload, typ }: TrustManifestSigningInput) => {
  const bytes: Uint8Array = payload;
  const manifestTyp: 'ai-catalog-trust-manifest+jws' = typ;
  void bytes; void manifestTyp;
  return 'protected..signature';
};
const content: TrustManifestContent = { contributor: 'did:example:alice', attestations: [], extensions: { 'com.example': true } };
const unsigned: UnsignedTrustManifest = { ...content, subject };
const readonlySelection: readonly string[] = [extensionKeys.policyUrls, 'com.example.capabilities'];
const sourceInput: TrustManifestWithSubjectSource = {
  ...content, subjectSource: { entry: entryWithUrl, extensionKeys: readonlySelection },
};
const unionInput: UnsignedTrustManifest | TrustManifestWithSubjectSource = Math.random() > 0.5 ? unsigned : sourceInput;
const signedUnion: Promise<SignedTrustManifest> = signTrustManifest(unionInput, callback, metadata);
const signedEntryUnion: Promise<SignedTrustManifest> = signTrustManifest({
  ...content, subjectSource: { entry: unionEntry, extensionKeys: ['com.example.capabilities'] as const },
}, callback);
// @ts-expect-error Shared content forbids an already supplied subject.
const contentWithSubject: TrustManifestContent = { ...content, subject };
// @ts-expect-error Shared content forbids an already supplied signature.
const contentWithSignature: TrustManifestContent = { ...content, signature };
// @ts-expect-error Authoring content has no unknown root fields.
const unknownContent: TrustManifestContent = { ...content, future: true };
// @ts-expect-error An unsigned manifest continues to require its explicit subject.
const unsignedWithoutSubject: UnsignedTrustManifest = content;
// @ts-expect-error Unsigned manifests cannot contain a signature.
const signedUnsigned: UnsignedTrustManifest = { ...unsigned, signature };
// @ts-expect-error Source authoring input has no unknown root fields.
const unknownSourceInput: TrustManifestWithSubjectSource = { ...sourceInput, future: true };
// @ts-expect-error The source instruction has a closed authoring shape.
const unknownSourceField: TrustManifestWithSubjectSource = { ...content, subjectSource: { entry: entryWithUrl, future: true } };
// @ts-expect-error Source input cannot supply an explicit subject.
const sourceWithSubject: TrustManifestWithSubjectSource = { ...sourceInput, subject };
// @ts-expect-error Source input cannot supply a completed signature.
const sourceWithSignature: TrustManifestWithSubjectSource = { ...sourceInput, signature };
const signed: Promise<SignedTrustManifest> = signTrustManifest({ contributor: 'did:example:alice', subject }, callback, metadata);
const signedFromEntry: Promise<SignedTrustManifest> = signTrustManifest(sourceInput, callback, metadata);
const signedWithDefaults: Promise<SignedTrustManifest> = signTrustManifest({ contributor: 'did:web:example.com', subject }, callback);
const signedEntryWithDefaults: Promise<SignedTrustManifest> = signTrustManifest({ contributor: 'did:web:example.com', subjectSource: { entry: entryWithData } }, callback);
const signedWithExpiry: Promise<SignedTrustManifest> = signTrustManifest(sourceInput, callback, expiryMetadata);
// @ts-expect-error Signature metadata follows the signing callback.
signTrustManifest({ contributor: 'did:example:alice', subject }, metadata, callback);
// @ts-expect-error Source calls also take the callback second and metadata third.
signTrustManifest(sourceInput, metadata, callback);
// @ts-expect-error A source requires an entry.
signTrustManifest({ ...content, subjectSource: { extensionKeys: readonlySelection } }, callback);
// @ts-expect-error Extension selectors are arrays of exact string keys.
signTrustManifest({ ...content, subjectSource: { entry: entryWithUrl, extensionKeys: 'com.example.capabilities' } }, callback);
// @ts-expect-error Extension selectors must contain strings.
signTrustManifest({ ...content, subjectSource: { entry: entryWithUrl, extensionKeys: [42] } }, callback);
// @ts-expect-error Source entries must be catalog entries.
signTrustManifest({ ...content, subjectSource: { entry: subject } }, callback);
// @ts-expect-error Signing callbacks supply the JWS, not signature metadata.
signTrustManifest({ contributor: 'did:example:alice', subject }, callback, { jws: 'protected..signature' });
const flattened: { protected?: string; payload: string; signature: string; header?: Record<string, unknown> } = { protected: 'header', payload: 'payload', signature: 'signature' };
const callbackResult: JwsSigningResult = flattened;
signTrustManifest({ contributor: 'did:example:alice', subject }, async () => callbackResult, metadata);
// @ts-expect-error Signing requires an explicit subject or a subject source.
signTrustManifest({ contributor: 'did:example:alice' }, callback, metadata);
// @ts-expect-error Signing constructs the completed signature.
signTrustManifest({ contributor: 'did:example:alice', subject, signature }, callback, metadata);
const bothSubjects = { ...unsigned, subjectSource: sourceInput.subjectSource };
// @ts-expect-error Subject and subjectSource are exclusive, even on an existing variable.
signTrustManifest(bothSubjects, callback, metadata);
// @ts-expect-error A source cannot be combined with an explicit subject.
signTrustManifest({ ...sourceInput, subject }, callback, metadata);
// @ts-expect-error Signing derives signer from contributor.
signTrustManifest({ contributor: 'did:example:alice', subject }, callback, { ...metadata, signer: 'did:example:alice' });
if (digestResult.status === 'algorithm_not_implemented') {
  const algorithm: string = digestResult.algorithm;
  void algorithm;
}
const unavailable: Error = new DigestAlgorithmUnavailableError('sha256');
void result; void authoredHost; void subjectWithoutIdentifier; void subjectWithoutVersion; void incompleteSignature;
void pluginType; void entriesWithData; void entriesWithUrl; void schema; void unavailable; void canonicalBytes;
void catalogSignaturePayload; void signaturePayload; void presigningPayload; void signatureCheck; void catalogSignatureCheck;
void dataBindingCheck; void urlBindingCheck; void unionBindingCheck; void dataCheck; void configuredDataCheck;
void urlCheck; void configuredUrlCheck; void signed; void signedFromEntry; void rawSchema;
void signedWithDefaults; void signedEntryWithDefaults; void signedWithExpiry;
void signedUnion; void signedEntryUnion; void contentWithSubject; void contentWithSignature; void unknownContent;
void unsignedWithoutSubject; void signedUnsigned; void unknownSourceInput; void unknownSourceField;
void sourceWithSubject; void sourceWithSignature;
void generatedDigest; void jsonDigest; void unionDigest;
void jsonDigestResult; void stringDigestResult; void nullDigestResult; void unionDigestResult;
void assertedCatalog; void assertionResult; void validationIssues;
`,
  );
  await writeFile(
    join(consumerDirectory, 'key-node-consumer.ts'),
    `import type { SignatureCheckOptions } from '${pkg.name}';
${nativeCryptoKeyTypeChecks}
`,
  );
  await writeFile(
    join(consumerDirectory, 'key-dom-consumer.ts'),
    `import { checkCatalogSignature, type SignatureCheckOptions } from '${pkg.name}';
declare const browserKey: Parameters<typeof globalThis.crypto.subtle.verify>[1];
const options = { publicKey: browserKey, expectedAlgorithm: 'ES256' } satisfies SignatureCheckOptions;
checkCatalogSignature({ specVersion: '0.9', entries: [] }, options);
crypto.subtle.exportKey('jwk', options.publicKey);
`,
  );
  await writeFile(
    join(consumerDirectory, 'tsconfig.json'),
    JSON.stringify(
      {
        compilerOptions: {
          target: 'ES2020',
          lib: ['ES2022'],
          module: 'NodeNext',
          moduleResolution: 'NodeNext',
          strict: true,
          exactOptionalPropertyTypes: true,
          resolveJsonModule: true,
          skipLibCheck: false,
          types: ['node'],
          noEmit: true,
        },
        include: ['consumer.ts', 'key-node-consumer.ts'],
      },
      null,
      2,
    ),
  );
  await writeFile(
    join(consumerDirectory, 'tsconfig.node-dom.json'),
    JSON.stringify({
      extends: './tsconfig.json',
      compilerOptions: { lib: ['ES2022', 'DOM'] },
      include: ['consumer.ts', 'key-dom-consumer.ts'],
    }, null, 2),
  );
  for (const configuration of ['tsconfig.json', 'tsconfig.node-dom.json']) {
    for (const compiler of ['typescript', 'typescript-5-5']) {
      run(node, [join(root, 'node_modules', compiler, 'bin', 'tsc'), '-p', configuration], {
        cwd: consumerDirectory,
      });
    }
  }
  // Node 22 declares Web Crypto without declaring globalThis.CryptoKey.
  run(npm, [
    'install', '--ignore-scripts', '--no-package-lock', '--no-audit', '--no-fund',
    '--fetch-retries=1', '--fetch-timeout=30000', '@types/node@22.20.5',
  ], { cwd: consumerDirectory });
  for (const configuration of ['tsconfig.json', 'tsconfig.node-dom.json']) {
    for (const compiler of ['typescript', 'typescript-5-5']) {
      run(node, [join(root, 'node_modules', compiler, 'bin', 'tsc'), '-p', configuration], {
        cwd: consumerDirectory,
      });
    }
  }
  run(node, [join(root, 'scripts', 'smoke-browser.mjs'), join(consumerDirectory, 'node_modules', pkg.name)]);
} finally {
  await rm(temporaryDirectory, { recursive: true, force: true });
}
