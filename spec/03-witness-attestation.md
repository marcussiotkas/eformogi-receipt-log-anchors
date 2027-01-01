# 03. Witness attestation

*Draft 0.1. Reference implementation: `api/request-attestation.js`, `api/resolve-witness-token.js`, `api/revoke-witness-request.js`, `api/witness-requests.js`, `api/publish-attestation.js`, `shared/witnessCountersig.js`, `shared/witnessIdentity.js`, `api/admin-witness-identity.js`, `api/_lib/witness-history.js`, `api/verify-receipt.js` (attestation folds, rollup, identity levels), `api/revoke-family-receipt.js`, `api/dispute-attestation.js`, `frontend/src/pages/VerifyReceiptPage.jsx` (tier labels, identity chips, honesty blocks). Vectors v05, v12.*

## 3.1 What a witness is

A **witness** is an adult outside the family who puts their name on one specific receipt: a work sample (`ws_`) or a single course row (`cr_`). The witness produces an **attestation** (`att_`), which is itself a public, content-addressed, logged receipt. A witness never edits the family's record; disagreement is recorded beside the family's claim and rendered openly (pin #6: disagreement is rendered, never hidden). The operator never validates the role or the relationship a witness claims (pin #2: roles and relationships are self-declared); the operator records and discloses facts about the ceremony, states how far the signer's identity was checked (section 3.9), and, when enabled, countersigns that the ceremony happened.

## 3.2 Request

A family asks a specific person to witness a specific receipt.

`POST /api/request-attestation` (authenticated as the family account)

| field | type | required | meaning |
|---|---|---|---|
| `ws_receipt_id` or `cr_receipt_id` | receipt id | exactly one | the target; it MUST already exist in the public ledger |
| `witness_email` | string | yes | lowercased; stored in plaintext on the request row so the invitation can be sent; never copied to the public `att_` row |
| `note` | string, at most 500 | no | the family's message to the witness |
| `competency` | object | no; `cr_` targets only | a competency-evidence claim (chapter 08, section 8.7): `{jurisdiction, taxonomy_version, attribute_id, evidence_kind, evidence_ref, rubric_level: null}`. Normalized by the taxonomy module and refused when it names anything the jurisdiction has not defined (an unknown attribute, kind, jurisdiction, or version; a non-null `rubric_level`; an empty or over-long `evidence_ref`); `evidence_ref` passes the firewall like a statement. Stored on the request row, outside every hash domain; refused with 503 until its column exists. The same claim is accepted from an issuer on a course row it declared (`api/issuer/declare-competency.js`). |

Rules (MUST):

- The request is bound to the requesting account (`requester_user`). Anonymous requests are refused so witness inboxes cannot be enumerated.
- The **token** is 32 bytes from a cryptographic random source, rendered as 64 lowercase hex, opaque, and single-use: once `fulfilled_at` is set, a second signing with the same token is refused at publish time (section 3.4, rule 8).
- Re-requesting the same ask returns the existing token instead of minting a second one. The ask is the `(target, witness_email)` pair, plus the whole `competency` when one is present, so one witness can be asked about two attributes on one course and each ask has its own row.
- Rate: 20 requests per minute per IP (`api/request-attestation.js`), on top of the sign-in requirement.

## 3.3 Landing and lifecycle

The witness opens `/witness/<token>`. `GET /api/resolve-witness-token`, token in the `Authorization: Bearer <token>` header (public), resolves the token to the minimum context needed to sign: `target_kind` (`work_sample` or `course`) and the surface fields of the target (for a course: `course_title`, `term`, the family-stated grade, `credits`). The `?token=` query form was retired Nov 3 2026: a capability token never rides in a URL. When the invitation carries a competency claim (section 3.2), the response also carries `competency` (re-normalized through the taxonomy on the way out; a stored claim the taxonomy no longer recognizes resolves as an ordinary course ask), `competency_attribute_name`, `competency_evidence_kind_label`, `portrait_source_line`, and `grade_optional: true`; otherwise `competency` is null and `grade_optional` is false. No write happens on resolve.

| status | condition | HTTP on resolve |
|---|---|---|
| `pending` | not fulfilled, not revoked, younger than 60 days | 200 |
| `signed` | `fulfilled_at` set | 200 with `fulfilled: true` and `fulfilled_at`; the page shows the request as already signed. Single use is enforced at publish time, not at resolve. |
| `withdrawn` | family revoked the link (`revoked = true`) | 410 |
| `expired` | older than 60 days | refused |

The family lists its own requests (`GET /api/witness-requests`) and may revoke a pending one by token or by target id (`POST /api/revoke-witness-request`); ownership is enforced against `requester_user` from the verified session.

The signing page never pressures the person it invited (pin #4). No scheduled job writes to an attestation request or contacts the person it invited, so an unsigned invitation is never chased; the only scheduled read is a count of pending invitations for the operator's own queue. A request that is ignored simply expires at 60 days. The operator MUST NOT add a reminder sequence, a countdown, a completion meter, or a score of the signer to this surface.

## 3.4 Signing

`POST /api/publish-attestation` (public; no account for the witness)

| field | type | required | in `att_` hash | meaning |
|---|---|---|---|---|
| `id`, `sha256` | strings | yes | (derived) | the client's derivation; the server re-derives and refuses a mismatch |
| `ws_receipt_id` or `cr_receipt_id` | receipt id | exactly one | yes | target |
| `signer_name` | string, at most 120 | yes | yes | self-declared |
| `signer_role` | string, at most 120 | yes | yes | self-declared |
| `signer_organization` | string, at most 200 | no | yes | self-declared |
| `signer_relationship` | string, at most 200 | `cr_` only, required | yes | free text such as `tutor weekly 18mo`; never fact-checked |
| `signed_grade` | string, at most 32 | `cr_` only; required unless the presented invitation carries a competency claim for this exact row, in which case it MAY be absent | yes (null when absent) | the grade the witness attests to; MAY differ from the family-stated grade. A null grade is a Portrait evidence signature: the witness signed what they saw, not the grade, and it does not count as a grade co-signature (section 3.6) |
| `statement` | string, at most 1000 | no | yes | free text |
| `signer_email` | string | no | as `email_hash_input` (lowercased) | stored only as `signer_email_hash = sha256(lowercase)` |
| `signed_at` | ISO 8601 | no (server default now) | no | the leaf timestamp |
| `request_token` | 64 hex | required for `cr_` targets; optional for `ws_` | no | binds the signing to an invitation |

Server rules (MUST):

1. **Firewall first.** `statement` and `signer_relationship` are scanned by the deterministic firewall (`shared/firewall.js`, `policies/firewall.md`) before anything is hashed or stored; a statement carrying an SSN, a card number, or an injection payload is refused with a receipt of what was blocked. This validates the text's safety, never the claim's truth.
2. **Target must exist** in the public ledger. Attestations on unknown ids are refused so nobody can inflate "witnessed by N" against a receipt that was never issued.
3. **Course rows require an invitation.** A `cr_`-targeted attestation MUST present a live token minted by the issuing family for that exact `cr_` (not revoked, not older than 60 days). A walk-up signature on a transcript-grade row is refused (ruling of 2026-09-04). Work samples accept walk-up signatures from `/verify/ws_<id>`.
4. **No self-attestation on course rows** (pin #9). When both the signer's email hash and the transcript issuer's email hash are known and equal, the `cr_` attestation is refused with `self-attestation refused`. On a work sample the same condition is allowed and **labeled** (`signer_is_issuer: true`): a homeschool parent witnessing their own child's project is legitimate life, co-signing their own grade assignment is not.
5. **Domain credibility is not granted from a claimed address.** `signer_verification` is the field about the address the signer **typed**, and it is `self_declared` for every signer; `domain_matched` is reserved for a future mailbox-proof flow and MUST NOT be set from an unverified email (red-team finding, 2026-08-13). The identity level of section 3.9 is a different field asking a different question, and it reads the address the family **invited**, proven by the single-use emailed token, never the typed one.
6. **Idempotent.** Re-posting the same attestation returns `existed: true`; the same id with a different hash is a 409.
7. **The identity level is recorded, not claimed.** The server writes `witness_identity_level` and `witness_identity_source` from the invited address alone, under the conditions in section 3.9. A level supplied in the request body is ignored.
8. **A token is single use, and a signature is never relabeled.** A presented token whose invitation is already fulfilled is refused unless it was fulfilled by this very `att_` (an idempotent re-post). When the posted `att_` already exists and the presented token names an unfulfilled invitation for the same target, that invitation is marked fulfilled by the existing `att_` only if the existing signature is younger than ten minutes and has not yet answered any other invitation (the case of a first invitation left open because the signer typed a different address); otherwise the invitation stays open. A signature that already answers one invitation is never claimed by a later token, so two attributes on one course take two signatures: the signing page pre-fills the statement of a competency ask with the attribute name and the evidence, editable, so a witness answering two asks does not produce identical words by default. Whether the grade is optional is read from the presented invitation alone (rule 7's posture): nothing in the request body can make it optional.

Ceremony observations recorded **outside** the hash, disclosed on every verify surface, never used to block:

| field | values | meaning |
|---|---|---|
| `witness_binding` | `emailed_link`, `direct` | how the witness reached the signing page |
| `signed_from_invited_address` | true, false, null | whether the signer's email hash equals the invited address (null when unknowable) |
| `signer_is_issuer` | true, false, null | parent-as-witness label on `ws_` |
| `signer_verification`, `signer_email_domain` | `self_declared`, null | see rule 5 |
| `witness_identity_level` | 0, 1, 2 | how far the signer's identity was checked; 3 is never stored, see section 3.9 |
| `witness_identity_source` | `domain`, staff free text, null | how the level was reached; the free text stays internal and only `domain` or `manual` is published |
| `witness_identity_verified_at` | timestamp or null | server clock at the moment of the check, never the client's `signed_at` |
| `org_countersig`, `org_key_id` | multibase signature, `did:web:eformogi.com#key-1` | section 3.5 |
| `hidden_by_issuer_at` | timestamp or null | section 3.7 |

After a successful insert the attestation is appended to the transparency log with `issued_at = signed_at`, and, if a token was used, the request is marked fulfilled and the family is notified.

## 3.5 Organization countersignature

When family signing is enabled (`EFG_SIGNED_RECEIPTS`), the operator countersigns the **ceremony**: Ed25519 with the published organization key over `'eformogi-witness-countersig-v1:' + <the att_ leaf payload>` (chapter 02, section 2.5). This asserts "the operator's infrastructure processed this attestation at this time and its bytes have not changed." It asserts nothing about who the witness is. The context prefix is distinct from the family receipt context and the tree-head context so no signature can be replayed as another kind (vector v12; a context-stripped signature MUST fail).

## 3.6 Tiers as displayed

Each course row carries a `tier` chosen by the family in the builder. Verify surfaces render the tier as a chip with these labels, and MUST describe them as the issuer's description of the source, never as a rank the operator awards:

| tier value | label | meaning as rendered |
|---|---|---|
| `self` | Family-stated | the family wrote it down |
| `family` | Family-graded | the family graded against a rubric |
| `mentor` | Co-signed | an outside teacher, coach, mentor, or supervisor put their name on it |
| `receiver` | Source-verified | the family states the claim came directly from the source (a registrar record, a score report) |

Ledger corroboration rules (`api/verify-receipt.js`, `lookupTranscript`):

- A `mentor` chip renders normally only when the transcript has at least one course with an attestation on file (`course_signature_rollup.co_signed > 0`); otherwise it renders muted with the suffix "issuer-declared".
- A signature counts toward `signed_count`, `co_signatures[]`, and `co_signed` only when it carries a grade. A Portrait evidence signature with a null grade (section 3.4) is listed in the transcript's Portrait section (chapter 08, section 8.7) and on the course row as a signature that did not sign the grade; it neither agrees nor dissents on a grade it did not sign.
- A `receiver` chip renders normally only when at least one on-ledger signature came from a matched institutional domain (`source_backed > 0`); since `domain_matched` is not currently granted, every `receiver` chip today renders as issuer-declared.
- A signer is **bound** when `signed_from_invited_address === true`, or `signer_verification === 'domain_matched'`, or an `org_countersig` is present. Only bound signers can move the transcript's dissent gauge (`dissenting_count`). Unbound attestations still render in full on the `cr_` page with their self-declared disclosure; they cannot impersonate verified disagreement (red-team finding, 2026-09-02).
- Wall badges count distinct signers by `signer_email_hash`; all anonymous signers collapse into one bucket.

## 3.7 Revocation, hiding, and the withdrawn state

| actor | act | mechanism | public effect |
|---|---|---|---|
| family | revoke a receipt it issued (`tr_`, `cr_`, `ws_`, `wn_`, `wl_`) | `POST /api/revoke-family-receipt {receipt_id}`; sets `revoked_at`; `tr_` cascades to its `cr_` rows | verify returns 200 `{verified: true, revoked: true, kind: "revoked", original_kind, id, hash, issued_at, revoked_at}`; content withheld; never a 404 (a 404 would be a memory hole) |
| family (issuer of the target) | hide an attestation on its receipt | same endpoint with an `att_` id; sets `hidden_by_issuer_at` | the row stops rendering and counting; the verify payload discloses `hidden_attestation_count` |
| family | withdraw a witness link | `POST /api/revoke-witness-request` | the token resolves 410; a signing attempt with it is refused |
| witness | revoke their own attestation | **planned** (gap: no witness-initiated revocation path exists; a witness who disputes their own signature uses the dispute rail) | |
| anyone | dispute an attestation | section 3.8 | nothing public changes |
| nobody | revoke a `kb_` | key establishment is a historical fact; rotation is the honest operation (chapter 04) | |

Guest-issued receipts (no bound account) cannot be revoked because no caller can prove issuance. An attestation whose target was revoked still verifies as the signer's own claim, with `target_revoked: true` and the target's content withheld.

## 3.8 Dispute

`POST /api/dispute-attestation {receipt_id: "att_...", statement, email?}` (public, 3 per minute per IP). A dispute is an allegation, not a verdict: it is written durably to the audit log and notifies a human; nothing on the public page changes until a person reviews it. The operator does not gatekeep evaluator legitimacy and does not auto-moderate.

## 3.9 Identity levels (0 to 3)

Shipped 2026-09-07. `shared/witnessIdentity.js` holds the single definition of the four levels and their names; `api/publish-attestation.js` earns the automatic step, `api/admin-witness-identity.js` is the human path, `api/_lib/witness-history.js` counts the history, and `api/verify-receipt.js` publishes the result on the `att_`, `ws_`, `cr_`, and `tr_` verify surfaces.

A level says how far the signer's **identity** was checked, and nothing else. It is a fact about the check the operator performed. It is not a rank of one signer against another, not a score of the work, and not a claim that the role the signer typed is real: names, roles, and relationships stay self-declared at every level, including level 2 (pin #2). Every surface MUST describe a level in those terms.

| level | name | how it is reached | the sentence a receiver reads |
|---|---|---|---|
| 0 | `email` | the default for every signature; nothing beyond an address | Email address only. No further identity check on file. |
| 1 | `verified domain` | automatically at signing time when the address the family invited belongs to a school, district, government, or military domain (`levelForEmail`, the one rule in `shared/institutionalDomains.js`) and the conditions in rule 4 hold, or when the signer's own proven address does (rule 7). It is never set by hand. | Invited at a school or organization address and signed through the link sent there. The address shows the organization, never the role: a student mailbox at the same school earns the same mark. From a proven address (rule 7): Signed from a proven school or organization address. The signer proved this address by email once. |
| 2 | `verified identity` | only by an Eformogi admin who checked an identity document, for counselors of record. The assertion is stored, never the document: the endpoint accepts an attestation id, a level, and a source string, and refuses a body carrying any other key | Identity checked against an identity document by Eformogi staff. Only the record of the check is kept, never the document. |
| 3 | `established history` | derived at read time, never stored. `effectiveLevel(stored_level, history_count)` returns 3 once the signer's `signer_email_hash` has co-signed `HISTORY_LEVEL_THRESHOLD` (5) or more **other** receipts from the family-invited address | Established history: a count of prior co-signatures on file over time. |

**Revised 2026-12-31.** Level 1 was named `verified domain or license` until this date. Until 2026-12-30 an Eformogi admin could also set level 1 by hand after looking up a professional license or registry entry. That path is closed: the operator does not look anyone up, `ADMIN_SETTABLE_LEVELS` holds level 2 only, and `POST /api/admin-witness-identity` answers a request for level 1 with a 400. A count of the production table on 2026-12-31 at about 00:28 UTC, before the endpoint change merged, found no signature in the table whose level was set by staff. The reference implementation still holds the sentence such a row would read ("A professional license or registry lookup was recorded by Eformogi staff."), so that a row set before the close would say what was recorded.

Rules (MUST):

1. **Only level 2 is settable** (`ADMIN_SETTABLE_LEVELS`), by `POST /api/admin-witness-identity` under the admin secret, with a required free-text `source` naming where and when the check happened. Every successful call is logged to `audit_log` as `witness_identity_set`, and the response reports whether the row landed. Level 0 is the default and is never set. Asking for level 1 or level 3 is a 400. Level 1 was settable until 2026-12-30; see the note above.
2. **Nothing about level 3 is stored.** It is computed on every read from ledger rows the receiver could count themselves. The stored level is left alone, so a stored 1 or 2 survives a signer whose history has not reached the threshold, and a signer who passes the threshold reads as 3 without any row being rewritten.
3. **The level sits outside the `att_` hash**, like the V31 and Phase C observations, in `witness_identity_level`, `witness_identity_source`, and `witness_identity_verified_at`. A missing column reads as 0 and null rather than failing a verify.
4. **The automatic step reads the invited address only**, and only when the token's target is this exact receipt, the invitation is not revoked, it is younger than 60 days, and the signer did not type a different address (`signed_from_invited_address` is not false). The signing endpoint is public, so an address the signer merely claims can never raise a level; the antibody is `tests/test-attestation-no-unverified-domain.js`.
5. **The staff `source` string is internal.** The public payload carries exactly one of three fixed words, `domain` (earned from the invited address), `proven_address` (the signer's own address, proven once; rule 7), or `manual` (recorded by staff). The free text stays in the row and in `audit_log`, and nothing else ever reaches `/verify`.
6. **The history count is a count, not a ranking.** It counts distinct other receipts co-signed from the family-invited address, capped at 99. A walk-up signature never increments anyone's history and reads 0 for itself, even under a real teacher's address hash.
7. **Signed from a proven address** (ratified by the founder on October 22, 2026, named by him). A signer who clicks the emailed claim link (`POST /api/signer-bind-claim`) proves that one mailbox once; the device that clicked holds the signer page's token. A later signature made from that device presents the token (`signer_page_token` on `POST /api/publish-attestation`), and the server records `witness_identity_source = proven_address` and `signer_verification = proven_address`, uses the page's `signer_hash` as the signature's identity when no address was typed, and sets `witness_identity_verified_at` to its own clock. The level is 1 only when the proven address's domain passes the same `levelForEmail` rule the invited address does, and only then is the domain published (`signer_email_domain`, the mailbox-proof the V31 posture waited for); otherwise the level stays 0 with this source. A typed address that differs from the page's identity means the token is ignored. A strong invitation (rule 4) wins over this path. The signature accrues to the signer's page the way a strong invitation's does. The claim link records the proven address's domain on the page (`signer_pages.proven_domain`, migration `2026-10-22-proven-address.sql`); the address itself never travels or is stored. Possession of the token is the proof, so the signing page's done screen lets the signer stop a device from signing from the address whenever the device holds a token (a shared tablet, a borrowed phone); the signatures already made are unchanged. Stopping also retires the token on the server (`POST /api/signer-page-forget` gives the page a fresh token and keeps everything accrued to it; added October 23, 2026), so a copy taken from the device stops working everywhere; the signer's next claim link, or next signature from an emailed invitation, carries the new token. The signer's hand-off code is keyed on the identity, never on the token, so a printed link survives the rotation. The sentence a receiver reads: "Signed from a proven address. The signer proved this address by email once; no further identity check on file." at level 0, and "Signed from a proven school or organization address. The signer proved this address by email once." at level 1.

What `api/verify-receipt.js` publishes for each signature:

| field | values |
|---|---|
| `identity_level` | 0 to 3, after the level-3 derivation |
| `identity_source` | `domain`, `proven_address`, `manual`, or null |
| `identity_verified_at` | timestamp or null |
| `witness_history_count` | 0 to 99 |

The four fields sit inside the `signer` object on the `att_`, `ws_`, and `cr_` payloads, beside the self-declared name and role. On a `tr_` payload they are one entry of the course's `co_signatures[]` with no `signer` wrapper, because a transcript row publishes how far each signer was checked without republishing who the signer said they were: the `cr_` page holds that, and the transcript links to it. The one exception is the transcript's Portrait section (chapter 08, section 8.7): each signed evidence row there carries the signer's self-declared `name`, `role`, and `organization` beside the four fields, because a row of evidence without the adult who saw it is hollow. That publishes nothing the `att_` page does not already publish; the course rollup itself still carries no name, email, or hash.

The stored column is `witness_identity_level`; the published field inside the `signer` object is `identity_level`. They are the same fact under two names. `signer_verification` (section 3.4, rule 5) is neither an alias nor a synonym: it reports the typed address, it stays `self_declared`, and it never moves because of a level.

The ladder adds no personal data to the public record. It publishes the level, the two-word source, the timestamp of the check, and the count. It never publishes the address, the address hash, the document, or the staff note.

Display (`frontend/src/pages/VerifyReceiptPage.jsx`): each co-signature renders a chip reading `Identity · <the level's name>`, with the source line ("Source: the address the family invited." or "Source: recorded by Eformogi staff.") and, at two or more, the sentence "This signer has co-signed N other records." A transcript prints the plain-sentence legend once for every level that appears on it rather than repeating a sentence on each row, and identical chips on one course collapse into a single chip carrying a count.

### 3.9a The signing device's attestation

A signature, and the in-room scan that opens the signing page, may carry one more fact beside it: that it was made in the Eformogi app on a genuine Apple device (App Attest, section 4.11 of the keys spec). The app sends an optional `device_attestation` of `{key_id, assertion}` with `POST /api/publish-attestation`, and an optional `X-Device-Attestation` header (base64 of the same object) with the scan. The assertion is made over the canonical JSON of `{content_hash, id, kind}` (keys sorted, no whitespace): for a signature, `kind` is `signature`, `id` is the `att_` id and `content_hash` is the signature's own `sha256`; for a scan, `kind` is `scan`, `id` is `qr_` and the first twelve hex characters of the code's SHA-256, and `content_hash` is the SHA-256 of the code. The server verifies it as the bind does, with the same `device_keys` row and a counter that must rise, and for a signer who is signed in the key must belong to that account. On success the row keeps a date and a key id (`signer_device_attested_at` and `signer_device_key_id` on the attestation, `scan_device_attested_at` and `scan_device_key_id` on the ask). The field sits beside the signature and not in the `att_` hash, so the id, the hash and every receipt are identical with and without it, and a missing, failed or replayed assertion changes nothing and never fails the signature or the scan. It says that a genuine instance of the app on a genuine Apple device made the signature or the scan; it does not identify the adult, and it is not an identity level. When the date is set, a reader sees one added sentence, never in place of the identity sentence: "Signed in the Eformogi app on an Apple device, on <date>." (Spanish: "Firmado en la app de Eformogi en un dispositivo Apple, el <fecha>.").

## 3.10 Worked example

The public demo attestation on `/verify/ws_demo_robotics` (a static fixture; no real student) has the shape a real one has:

```json
{
  "id": "att_demo_coach",
  "kind": "attestation",
  "ws_receipt_id": "ws_demo_robotics",
  "signed_at": "2026-04-05T18:30:00Z",
  "signer": { "name": "Sarah Kim", "role": "Lead robotics coach", "organization": "Lincoln High FRC Team 4012" },
  "statement": "Maya was our drive team lead for the 2026 season. ..."
}
```

A real derivation (vector v05): signer `Sarah Kim`, role `Lead robotics coach`, organization `Lincoln High FRC Team 4012`, target `ws_abc123def456`, email `S.Kim@LincolnHS.org` (hashed as `s.kim@lincolnhs.org`) produces `att_5d9b296a66cb`.

## 3.11 The signer's own signature

Added Nov 18 2026. A witness who holds a signer key (chapter 04, section 4.9) MAY also sign the attestation with it. Everything in sections 3.4 to 3.10 stands unchanged; this is one more signature beside the attestation, outside the `att_` hash domain.

**What is signed.** The signer's browser has already computed the attestation's id and hash from the exact fields being attested (section 3.4). The key signs:

```
'eformogi-attestation-sig-v1:' + JCS({ att_id, sha256 })
```

The context string is its own, so this signature cannot be replayed as a receipt signature (chapter 04), a proof of possession, or a key handover.

**Rules (MUST).**

1. The operator MUST verify the signature against the key's public half, and against the id and hash it re-derived itself, before anything is written.
2. Only an active key signs. A retired key MUST be refused.
3. A signature that was asked for and cannot be honored MUST refuse the whole request. A signer who chose to sign with a key is never silently recorded with a typed name alone.
4. The first signature kept for an attestation MUST NOT be replaced.
5. A reader MUST be told about the signature only after it verifies against the key binding (`kb_`) of the key, and after the id is checked against the hash. Where the signature is stored is not trusted.
6. Words shown to a reader MUST say which key signed and when that key was established. They MUST NOT say who the signer is on the strength of the key.

**In a proof.** An attestation's proof (chapter 06, section 6.4.1) carries `signer_signature`: `sig`, `key_id`, `alg`, `context`, `public_jwk`, `kb_receipt_id`, `key_established_at`, and `custody: "held_by_signer"`. The reference verifier checks it with no call to the operator.

**What it adds, and what it does not.** It is the first statement in the Record that the operator could not have made: the operator stores nothing that opens the key. It shows that the same key signed each time. It does not show who holds the key; the identity level of section 3.9 is still a separate check, and section 4.9 states the limits of the key itself.

## 3.12 A statement the signer writes first

Added Nov 18 2026. In sections 3.2 to 3.4 the learner asks and the witness answers. This section is the other direction. A witness who holds a signer key (chapter 04, section 4.9) writes what a learner did, signs those words on their own device, and hands the learner a link. Nothing is on any record until the learner adds it.

**The statement.** One JSON object in exactly this shape. No other field is allowed.

| field | type | meaning |
|---|---|---|
| `v` | integer | `1` |
| `kind` | string | `"credit"` |
| `for_name` | string, 1 to 40 | the learner's first name, as the signer wrote it |
| `what` | string, 1 to 200 | what the learner did, in the signer's words |
| `when` | string, 1 to 60 | when it happened, in the signer's words |
| `entry_kind` | string | one of `volunteer`, `job`, `project`, `course`, `competition`, `mentor` |
| `signer` | object | `name` (1 to 80), `role` (1 to 80), `organization` (up to 120, or null): what the signer wrote about themselves |
| `key_id` | string | the signer key, a `did:key` |
| `written_at` | string | ISO 8601, UTC, ending in `Z` |
| `nonce` | string | 32 lowercase hex characters |
| `hours` | number, optional | 0 to 999.9, at most one decimal place |

Lengths count code points. A string carries no leading or trailing space and no control character. A statement that is not already exact is refused. It is never trimmed or repaired, because the signature is over the exact words.

**What is signed.**

```
sha256 = SHA-256( JCS(statement) )
'eformogi-credit-sig-v1:' + JCS({ sha256 })
```

The context string is its own, so this signature cannot be replayed as an attestation signature (section 3.11), a receipt signature, a proof of possession, or a key handover. `hours` is the one number in the Record that may carry a decimal. It is serialized as RFC 8785 serializes a number, in its shortest form (`112.5`, `200`).

**Rules (MUST).**

1. The operator MUST verify the signature against the public half of an active signer key that belongs to the account making the request, before anything is stored. A statement whose `written_at` is more than ten minutes from the operator's clock MUST be refused.
2. A stored statement is attached to no learner. It MUST NOT appear on any record, page, or count until a learner adds it. The operator sends nothing to anyone about it: the signer hands the link over themselves.
3. A statement nobody has added MUST be deleted 30 days after it was written. The signer MAY take it back sooner, and the person holding the link MAY say it is not theirs.
4. When a learner adds it, an ordinary work sample (`ws_`, chapter 02) and an ordinary attestation (`att_`, section 3.4) are made. The work sample's title MUST equal `what` character for character, and its hours MUST equal `hours`. The operator MUST refuse the claim otherwise.
5. One statement becomes one attestation, once.
6. A reader MUST be told that the signer wrote the words only after the stored statement verifies against the key binding (`kb_`) of its key. Where the statement is stored is not trusted.
7. The statement names the learner. It MUST NOT be served to anyone but the signer who wrote it and the learner who added it, and it MUST NOT be in a proof.

**In a proof.** The proof of an attestation made from a statement (chapter 06, section 6.4.1) carries `signer_statement`: `sha256`, `sig`, `key_id`, `alg`, `context`, `public_jwk`, `kb_receipt_id`, `key_established_at`, and `custody: "held_by_signer"`. It carries no words. The reference verifier checks the signature over the named hash with no call to the operator.

**The statement file.** The learner who added a statement, and the signer who wrote it, can each download it as one file: `type: "eformogi-signed-statement"`, `v`, `statement`, `sha256`, `sig`, `alg`, `context`, `public_jwk`, `kb_receipt_id`, `key_established_at`, and on the learner's copy `att_receipt_id`. The file verifies on its own, because the key's id is inside the signed words and a `did:key` id is the public key. The learner hands the file to whom they choose. A verifier given the file and the proof checks that the words in the file are the words the proof names by hash (chapter 06, section 6.4.2).

**What it adds, and what it does not.** The words are ones a key the operator cannot use has signed, so the operator could not have written them. It does not show who holds the key. It also does not bind the statement to the attestation by anything but the operator's record: the `att_` hash domain does not cover the statement, and the signer's key signed the words, not the attestation's id. A reader who wants more than that record compares the words in the statement file with the work sample they were shown.

## 3.12a The letter form

A reader that asks a teen's supervisor for "a letter" can read the signature the supervisor already made as one. `/letter/<att_ id>` renders a work-sample signature as one printed page, and `GET /api/letter?id=<att_ id>` serves the same facts as fields. Both are free and need no account.

The letter is a rendering and adds nothing. It holds the date of the signature, the signer's name and role as signed, the words tapped for how the signer saw it and for how long (read back from the leading sentence the sign page wrote into the statement, in the words of `shared/tapWords.js`), the statement exactly as signed, the item's title and date, and how the signer was identified in the words the verification page already uses. It makes no request of the signer and offers no way to contact the signer.

The hash on the letter is the signature's own: the same `att_` hash the verification page shows, so a reader who follows the line "Check this letter at <verification URL> with the code <short hash>" lands on the page that answers it. The fields never carry an email address, a domain or an address hash. A signature on a course row, on a withdrawn item, or on an account still held from the public has no letter. The letter does not change what a signature proves (section 3.13).

## 3.13 What this does not prove

An attestation proves that someone who typed this name, role, and statement signed this exact receipt at this time, and, when countersigned, that the operator processed that signing then. It does not prove the signer is who they say they are, holds the role they claim, or evaluated the work competently. The verify page says exactly this: receivers should verify each signer's identity independently; the operator does not gatekeep evaluator legitimacy. An identity level (section 3.9) narrows that gap without closing it. It reports how far the address behind the signature, or the identity behind the address, was checked, and it says nothing about whether the claimed role is real or the judgment sound. A "Co-signed" chip still means a named person signed.
