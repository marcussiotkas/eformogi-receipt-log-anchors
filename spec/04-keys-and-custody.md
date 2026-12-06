# 04. Keys and custody

*Draft 0.1. Reference implementation: `shared/ed25519.js`, `shared/familySigning.js`, `shared/vaultEnvelope.js`, `frontend/src/services/webCrypto.js`, `frontend/src/services/vaultCloudSync.js`, `frontend/src/services/vaultEnvelopeClient.js`, `frontend/src/services/vaultKeyCustody.js`, `api/vault-key.js`, `frontend/src/utils/receiptSignature.js`, `api/verify-receipt.js` (loadIssuerSignature), `supabase/SIGNED_RECEIPTS_V1_PHASE_A.sql`, `supabase/V42_ZK_FAMILY_KEY_WRAPS.sql`, `docs/H1_STAGE2_ZERO_KNOWLEDGE_ADR.md`. Vectors v09, v10, v11.*

## 4.1 Three kinds of key, their signed artifacts, and their contexts

| key | identifier | signs | context prefix |
|---|---|---|---|
| organization key (one) | `did:web:eformogi.com#key-1` | signed tree heads (chapter 05), witness countersignatures (chapter 03), Verifiable Credentials (chapter 07) | `eformogi-sth-v1:`, `eformogi-witness-countersig-v1:`, and the eddsa-jcs-2022 sign input |
| family key (one per family account) | `did:key:z6Mk...` | the family's own receipts (`tr_ cr_ ws_ wn_ wl_`) | `eformogi-receipt-sig-v1:` |
| signer key (one active per adult signer; added Nov 18 2026, section 4.9) | `did:key:z6Mk...` | the proof that its holder is the one asking, the handover to the key that follows it, an attestation the holder signs (chapter 03, section 3.11), and a statement the holder writes (chapter 03, section 3.12) | `eformogi-signer-pop-v1:`, `eformogi-signer-link-v1:`, `eformogi-attestation-sig-v1:`, `eformogi-credit-sig-v1:` |

Every context prefix is distinct and frozen (gate-tested). A signature MUST be verified with its context prepended; a signature over the bare message MUST NOT verify (vector v11). This is what stops a receipt signature from being replayed as a tree head, or a countersignature as a family signature.

All keys are Ed25519. Public keys are exchanged as JWK `{kty: "OKP", crv: "Ed25519", x}`. Signatures are 64 raw bytes rendered as `'z' + base58btc(bytes)`.

## 4.2 The organization key

- Public JWK `x = Oo09J95ausJIDH4nnNNy6wfKgveRbGgDsX9V3Y0xyMQ`, served in the DID document at `/.well-known/did.json` as verification method `did:web:eformogi.com#key-1` (type `JsonWebKey2020`) and embedded in the reference verifier.
- Per the setup runbook (`docs/ANCHORED_LEDGER_SETUP.md`, step 1) and the source comment in `shared/ed25519.js`, the private half lives only in the deployment environment (`VC_SIGNING_PRIVATE_KEY`) and the founder's password manager, with the key ceremony recorded as performed on 2026-07-05. This draft reports that record; it has not been independently verified.
- **Drift guard.** Before every signing operation the implementation derives the public key from the private key and refuses to sign unless it equals the published `x` (`loadPrivateKey`). A rotated or wrong private key can never silently sign under the published identity.
- **Rotation:** planned. There is no second published key and no rotation statement format yet. The anchored ledger (chapter 05) means pre-rotation tree heads stay verifiable against the old key and a forked history is detectable from third-party git timestamps; the rotation procedure itself (new `#key-2`, signed rotation statement in the anchor repository) is unbuilt.

## 4.3 The family key

Minted on the family's first publish after family signing is enabled (`EFG_SIGNED_RECEIPTS=1`); flag off means no keys are read or written and receipts publish unsigned.

| field (table `family_signing_keys`) | type | meaning |
|---|---|---|
| `user_id` | uuid | the family account; deleting the account deletes the private key (cascade) while the public binding survives so issued receipts stay verifiable |
| `key_id` | `did:key:z6Mk...` | multicodec `0xed 0x01` + 32-byte public key, base58btc, multibase `z` |
| `public_jwk` | JWK | |
| `private_wrapped` | `vk1:` envelope | the 32-byte seed, AES-256-GCM wrapped under the server-held `VAULT_KEK` (section 4.6): **escrow** |
| `kek_version` | int | 1 |

Signing (`signPublishedReceipt`): after a receipt row is inserted and its leaf appended to the log, the implementation signs `'eformogi-receipt-sig-v1:' + <leaf payload>` (chapter 02, section 2.5) with the family key and stores `issuer_sig`, `issuer_key_id`, `sig_alg: "Ed25519"` on the receipt row. The signature binds the same bytes the log anchors, so signer and log can never disagree about what was signed. The signature columns are outside every hash domain.

Rules (MUST):

- **No self-heal.** If a stored key fails to unwrap (KEK drift, corruption), the implementation publishes unsigned and alerts; it MUST NOT mint a replacement over the old identity. A silently swapped signing key is an identity break, strictly worse than a missed signature. Recovery is a human decision.
- **Best effort, never blocking.** A signing failure MUST NOT fail, slow, or reshape a family's publish.
- **Guest publishes are never signed** (no account, no key).
- `publish-attestation` is deliberately not family-signed; the witness model is chapter 03.
- **Rotation:** planned (gap: no family signing-key rotation path; a new key would need a new `kb_` and a signed link from the old key). **Recovery:** because the seed is escrowed the family cannot lose it; that is the trade escrow makes, stated in section 4.7.

### Retirement and handover

Added Nov 28 2026. When an adult account establishes a signer key (section 4.9) and a `family_signing_keys` row exists for that account, the implementation signs a link from the family key to the signer key with the family key (it still holds that seed): `eformogi-signer-link-v1:` + JCS(`{from, to}`), kept as `link_sig` on the new signer row. It then marks the family row retired by setting `retired_at` and `superseded_by` (the new `did:key`). The old key is never edited otherwise, and receipts it signed stay valid for it. A retired family key MUST NOT sign again, and the implementation MUST NOT mint a replacement over it. An account that holds an active signer key MUST NOT have its receipts signed with the family key; the account's own key signs them in the browser, and the server verifies and stores that signature (`own_sig`: `{sig, key_id}`, accepted only when `key_id` is the account's active signer key and the signature verifies over `eformogi-receipt-sig-v1:` + the leaf payload). A publish without a valid own signature from such an account is stored unsigned and says so. Guests, learners' accounts, and accounts without a signer key are unchanged.

## 4.4 The `kb_` key binding

Minting a family key appends a public receipt establishing it. The payload is frozen (vector v09):

```
{"established_at":"2026-07-17T00:00:00.000Z","key_id":"did:key:z6MkiPpc1FZaVEji99SsAa5GyfGprgJVgfpQCVcoZQyBxv2X","public_jwk":{"crv":"Ed25519","kty":"OKP","x":"Oo09J95ausJIDH4nnNNy6wfKgveRbGgDsX9V3Y0xyMQ"}}
```

| field | type | meaning |
|---|---|---|
| `established_at` | ISO ms | the mint time; also the leaf `issued_at` |
| `key_id` | did:key | MUST equal the did:key derived from `public_jwk.x` |
| `public_jwk` | `{crv, kty, x}` only | reduced to the three OKP members |

`kb_` id = `kb_` + first 12 hex of sha256(canonical payload); the vector above yields `kb_b5ed898815ac`. The row lives in `key_binding_receipts` (no PII by construction), resolves at `/verify/kb_<id>` with `custody: "escrowed_by_eformogi"`, and is logged like any other receipt, so a swapped or backdated key would be publicly visible. `kb_` receipts are never revoked. One exception is on record: the log's table refused the `kb` prefix until 2026-11-19, so the key records made before that day entered the log late. For those, the log shows only that the record existed by the first signed head that covers it, and a note in the public mirror says so.

## 4.5 What a receiver can check in the browser

The verify payload for a signed receipt carries (`issuer_signature`):

| field | meaning |
|---|---|
| `sig` | multibase signature over the context-prefixed leaf |
| `key_id` | the family did:key |
| `alg` | `Ed25519` |
| `public_jwk` | from the `kb_` binding |
| `kb_receipt_id`, `key_established_at` | the binding's own verify page and timestamp |
| `custody` | `escrowed_by_eformogi` for every family (the signing key) |
| `vault_custody` | `{holder: "family", since}` only when that family completed the vault cutover (section 4.6); otherwise null |

The receiver's browser, not the operator, does the math (`receiptSignature.js`): it fetches the exact leaf bytes from `/api/receipt-proof` (served even while the leaf is still pending a tree head), falls back to reconstructing the leaf locally for `ws_`/`wn_`/`tr_` (whose payload `issued_at` is byte-exact with the leaf), imports `public_jwk` with WebCrypto, and verifies. Verdicts MUST be rendered honestly:

| verdict | meaning | page copy |
|---|---|---|
| `valid` | the browser verified the signature | "Signed by this family's records-office key" plus the escrow caveat |
| `invalid` | leaf bytes were available and the math failed | loud warning |
| `unsupported` | this browser's WebCrypto lacks Ed25519 | never rendered as a pass |
| `unavailable` | leaf bytes could not be obtained (log entry missing and reconstruction did not match; `cr_`/`wl_` leaves carry a publish-time timestamp the payload does not echo) | no local check claimed |

An unsigned receipt renders: "Not signed with a family key. This receipt verifies by integrity alone."

## 4.6 Vault custody: escrow versus family-held

The published receipts are public by design. The **private vault** behind them is a separate custody question with three layers, each with its own wire prefix:

| layer | key | prefix | custody | status |
|---|---|---|---|---|
| on-device person records (IndexedDB) | random non-extractable AES-256-GCM `CryptoKey` in a dedicated keystore | `wcv1:` | the device | built (signed-in users; a guest's sole copy stays plaintext because the cloud copy is the recovery path) |
| cloud vault rows (`vault_data.data`) | per-family random 256-bit DEK, AES-256-GCM | `vev1:` | the DEK | built ("encrypted at rest") |
| the DEK's wrap | Stage 1: server KEK (`VAULT_KEK`) | `vk1:` | **the operator** (escrow) | built, default for every family |
| the DEK's wrap after cutover | family passkey (WebAuthn PRF, HKDF) and a one-time recovery code | `zkw1:`, `zkr1:` + verify tag | **the family** | built, flag `VITE_ZK_CUSTODY`, per-family opt-in ceremony |

The Stage-1 to Stage-2 move re-wraps the DEK; the vault ciphertext never changes (no second data migration). The per-family cutover (`POST /api/vault-key`, action `cutover`) MUST refuse unless all of: an explicit confirm string, a passkey wrap on file, a recovery wrap on file, and a verified readback of the recovery code. On cutover the server overwrites its own wrap with the tombstone `zk-removed` and sets `server_wrap_removed_at`; from then on `GET /api/vault-key` returns `zk: true` and blobs the server cannot open, and the cloud sync HOLDS writes (never plaintext) while the family's key is locked.

Rotation after cutover (`rotate-wraps`) replaces both wraps and is authorized only by a timing-safe match of the current recovery code's one-way verify tag; the tombstone is never touched. Recovery is the recovery code, unwrapped on device; the code never leaves the browser. A family that loses both its passkey and its recovery code has an unrecoverable vault, by anyone, including the operator, and the security page says so.

## 4.7 The honest claims, exactly

| claim | true for | not true for |
|---|---|---|
| "Your browser checked this signature against the family's public key" | any receipt with a `valid` verdict | unsigned or `unavailable` receipts |
| "The family's signing key is held in escrow by the operator on the family's behalf" | every family, today | (no exception exists yet) |
| "This family holds the only keys to its vault; the operator cannot read it" | families with `server_wrap_removed_at` set (at the time of this draft, a single family) | every other family, whose vault is encrypted at rest under a key the operator still holds |
| "This signer's key is held by the signer; the operator stores copies it cannot open" | a key whose binding reads `custody: held_by_signer`, which the verify endpoint says only when the key has a row in `signer_keys` (section 4.9) | every family key, and any key with no such row |
| "This family's record is signed with a key only the family holds; the operator stores copies it cannot open" | a receipt whose signature `key_id` has a row in `signer_keys`, which the verify endpoint reports as `custody: held_by_owner` (section 4.9) | every receipt signed by a family key, including a retired one, for which the verify payload instead adds `escrow: {retired_at, superseded_by, linked_by_old_key}` when the account later took a key of its own |
| "Zero-knowledge" as a global product claim | nobody, and this specification MUST NOT be quoted as making it | |
| "No plaintext ever reaches the operator's servers" | nobody: document extraction is a transient server-side AI processing path for every family, including after custody cutover; an uploaded document is processed for field extraction and not retained (the declared exception in `docs/H1_STAGE2_ZERO_KNOWLEDGE_ADR.md`, disclosed on `frontend/src/pages/SecurityPage.jsx`) | |

The verify page states the per-family vault fact only when the server proved it, keeps the escrow caveat next to it, and says "when key custody moves to families, this page will say so."

## 4.8 What this does not prove

A valid family signature proves that the escrowed key bound to this family's account signed these leaf bytes when the operator's infrastructure published them. Because custody is escrow, it does not prove the family personally authorized that exact signing operation; it proves the operator signed under the family's identity as part of a publish the family initiated. A `kb_` proves when a key was publicly established, not who controls it. The organization key proves the operator's infrastructure signed, not that the operator vouches for any claim inside the receipt.

## 4.9 The signer key

Added Nov 18 2026. An adult who signs for a learner had no key: the signature was a name typed on a link, recorded by the operator (chapter 03). The signer key is the first key in this specification that the operator does not hold.

**Where it is made.** The key pair is generated in the adult's own browser (WebCrypto Ed25519). The operator receives the public JWK and never the private half.

**What the operator stores.** Locked copies of the 32-byte private seed, each AES-GCM under a key derived with HKDF-SHA256:

| copy | opened by | stored form |
|---|---|---|
| passkey copy (one or more) | a secret only that passkey produces (WebAuthn PRF), info `eformogi-signer-passkey-kek` | `skw1:` + base64(iv, ciphertext), with the credential id and the salt |
| recovery copy (exactly one) | a recovery code shown once and typed back, info `eformogi-signer-recovery-kek` | `skr1:` + base64(iv, ciphertext), with the salt and a one-way tag (info `eformogi-signer-recovery-tag`) |

The prefixes and info strings differ from the vault's (`zkw1:`, `zkr1:`, section 4.6), so a copy of one can never open the other. The recovery secret is read out of the code, never the reverse: 26 characters over a 30-letter alphabet hold a little under 128 bits, and a secret generated first would not always survive the trip into a code.

**The key is not a device.** A passkey is carried across a person's devices by the account that holds it, more than one passkey may hold a copy, and the recovery code opens the key anywhere. A key keeps at least one passkey copy and its recovery copy.

**Announcement.** A new signer key is announced with a key binding (`kb_`, section 4.4), unchanged: the binding says a key was established and when, and names nobody.

**Only the holder changes the copies.** Adding a passkey copy, removing one, or replacing the recovery copy MUST carry a signature by the key itself over `eformogi-signer-pop-v1:` + JCS(`{action, at, body_sha256, key_id, user_id}`), where `body_sha256` is the SHA-256 of the canonical request, and `at` MUST be within five minutes. A signed-in session alone MUST NOT be able to attach a new way to open the key.

**A new key is a new binding.** A key is never edited into another. The old key is retired and points at the one that follows it. A link between them is the old key's signature over `eformogi-signer-link-v1:` + JCS(`{from, to}`), and it is kept only when it verifies against the old key. Signatures a retired key made before it was retired stand.

**The operator is not the recovery authority.** If every copy is lost, the adult starts a new key with no link. The operator MUST NOT state that the new key belongs to the same person, and MUST NOT re-create or open a key.

**It signs the holder's own receipts too.** The signer key also signs the holder's own receipts (`tr_ cr_ ws_ wn_`) over the same context-prefixed leaf as the family key (section 4.3), so a receipt can be signed by a key only its family holds.

**What this does not prove.** A signer key proves that the same key signed each time, and when that key was established. It does not prove who the adult is; the identity level of chapter 03, section 3.9 is still a separate check. The page that makes and opens the key is served by the operator, so a changed page could take a key while it is open: custody here means the operator stores nothing that opens the key, and it does not mean the operator could never obtain one. A passkey provider that carries a passkey between devices can produce that passkey's secret. The learner still has no key of their own (section 4.3); that is the hand-off work of the identity plan.

## 4.10 Re-attestation before 2035

Added Nov 30 2026. Records are hash-addressed: a receipt is named by the SHA-256 of its canonical bytes, and the log commits to those hashes. What ages is the signatures over them, not the hashes. NIST has deprecated Ed25519 and the other elliptic-curve signature schemes after 2030 and disallows them after 2035, and a large enough quantum computer would let a forger sign what the organization never signed.

**The rule.** Before 2035 the operator will re-attest the log and the keys under a post-quantum signature scheme: a new organization key published in the DID document, and a signed statement under it over each existing tree head (the head already commits to every leaf through the Merkle root). Family and signer keys are re-bound the same way, by a new `kb_` receipt under the new scheme that names the old key. The old Ed25519 signatures stay in the record and keep verifying as history; they stop being the only proof.

**What carries the weight in between.** The OpenTimestamps anchors of chapter 05, section 5.6. A Bitcoin attestation commits to a head's hash, not to a signature, so it holds that the head existed on a given date whatever happens to Ed25519. A head with a Bitcoin attestation dated before an Ed25519 break cannot be forged after it. That is the quantum-safe layer, and it is why heads signed before the first re-attestation are stamped, and why the operator does not rewrite them.

**What this does not promise.** An OpenTimestamps anchor rests on SHA-256 and proof-of-work, not on Bitcoin's ECDSA signatures, so a break in Bitcoin's signature scheme does not invalidate an existing anchor; the anchors are the best existing layer, not a permanent one, and they too are re-stamped under whatever the chain then uses. The date 2035 is the outside limit, not the plan: the re-attestation is made when a standardized scheme and a verifier for it exist in the open verifier, whichever comes first.

## 4.11 App Attest: the date a capture was made in the app

Added Nov 30 2026. The iOS app is a capture instrument only. When it captures something, it can bind the capture to an Apple App Attest key, and the record then carries one honest fact about it: a date.

**What App Attest proves, and all it proves.** A key was made in the Secure Enclave of a genuine Apple device, by a genuine instance of the app named by its app identifier. A later assertion from that key, over a given subject, proves the same app on the same device produced it at that moment.

**What it does not prove.** Nothing about the content of a photo, a scan or a signature, and nothing about whether a scene was real. It does not say who held the device. A camera pointed at a screen passes. It is not a witness, it is not an identity level (chapter 03, section 3.9), and it is never counted as either.

**What the operator stores.** The device key's public half, a counter that only goes up, and for each capture the subject (an item, a signature or a scan), the SHA-256 of its content, and the date the assertion was accepted. The attestation receipt is not kept beyond its verification, and no photo, address or name is added by this feature. A date is shown on an item only when both the item's id and its content hash match a capture made by the same account, so a file uploaded again later never inherits the date.

**The honest words.** A reader is told "captured in the app on this device" and the date. The words "verified" and "checked" are never used for this fact, because the company did not look at the scene.

**The web app needs none of this.** A record made on the web is complete without it, and no item is marked down for lacking it.
