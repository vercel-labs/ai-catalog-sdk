# Specification snapshot interpretation

This SDK targets AI Catalog v0.9 (the v1.0 release candidate) at one exact [upstream specification snapshot](https://github.com/Agent-Card/ai-catalog/blob/4940f32f38142ca83327b4b0700477d172e29fa5/specification/ai-catalog.md) rather than a moving branch. The authoritative revision metadata lives in [`src/spec-revision.ts`](https://github.com/vercel-labs/ai-catalog-sdk/blob/main/src/spec-revision.ts); the generated [JSON Schema](../schema/ai-catalog.schema.json) copies it under `x-ai-catalog-specification`.

Catalog parsers accept specification majors 0 and 1, retaining compatibility with catalogs authored against the preceding `1.0` draft. The declared `specVersion` is preserved. Use `0.9` when authoring new catalogs against this snapshot.

The upstream specification and documentation are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); this SDK is an independent implementation. This document records consequential interpretation choices and differences from the pinned snapshot.

## Duplicate JSON member names

The SDK uses the last occurrence of each member name retained by `JSON.parse()` for verification and subsequent processing of authenticated claims, as permitted by the pinned snapshot.

## Forward compatibility

For forward compatibility, an unrecognized Trust Manifest field satisfies the SDK’s substantive-content requirement.

## Verification

The default 60-second clock tolerance for catalog and entry endorsement checks is an SDK choice permitted by the snapshot; callers can override it, including with zero.

The snapshot's [Safe Fetching](https://github.com/Agent-Card/ai-catalog/blob/4940f32f38142ca83327b4b0700477d172e29fa5/specification/ai-catalog.md#safe-fetching) rules require verification consumers to reject private-network destinations and recheck addresses after redirects. In Node.js, the SDK enforces these rules by checking DNS results and using those addresses for the connection. In browsers, the SDK relies on the browser's network-access controls: JavaScript cannot inspect or pin connection addresses, and browser policies can permit private-network access. The SDK's browser DID resolution therefore does not implement the snapshot's blanket private-address prohibition.

## Website discovery

The pinned snapshot's recommended agent-driven discovery procedure includes inspecting HTML `<link>` elements when no HTTP `Link` header is present. `discoverCatalog()` intentionally inspects HTTP headers and well-known locations only; catalogs advertised solely through HTML are not discovered. The procedure is a `SHOULD` recommendation, not a requirement for every catalog consumer.

The recommended discovery procedure expects a JSON media type for the catalog response. The SDK instead parses catalog responses as JSON regardless of their `Content-Type`, accepting catalogs from hosts that serve them without a JSON media type.

## Catalog entry loading

The pinned snapshot's accepted [ADR-0007](https://github.com/Agent-Card/ai-catalog/blob/4940f32f38142ca83327b4b0700477d172e29fa5/adr/0007-url-field-name.md) permits relative URI references in `url` fields while recommending absolute URLs. `loadCatalogFromEntry()` resolves relative references against the optional absolute `baseUrl`; a relative reference without a base returns `fetch_failed`. Use the containing catalog's final retrieval URL as its base, following [RFC 3986 section 5.1](https://www.rfc-editor.org/rfc/rfc3986#section-5.1). Successful inline loads return the supplied base unchanged as `url` to preserve that resolution context; the SDK does not assign inline catalogs a separate retrieval location.
