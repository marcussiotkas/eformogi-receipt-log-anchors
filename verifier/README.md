# The reference verifier

*Apache License 2.0. Part of The Record, protocol draft 0.1. Chapter [06. Verification](../06-verification.md) is the normative text; this page is how you run it.*

## What it does

`verify-offline.js` is one Node file with no dependencies, no configuration, and no network access. Given a proof file downloaded from a verification page, it answers one question: **is this receipt really in the signed, publicly anchored receipt log, and are the bytes the family sealed the bytes you are holding?** It answers without asking Eformogi anything, which is the point. If the operator's servers went dark tomorrow, a proof file and this script would still verify.

It checks, in order:

0. the proof's own labels agree with its contents: the `receipt_id` on the file is the `receipt_id` inside the logged leaf, and the `tree_size` on the file is the one the signed head names, so a genuine proof cannot be relabeled with another receipt's id; a label that is present but of the wrong type (an array, a number, `null`) fails this check rather than skipping it, and the final line names the id inside the leaf, never the label;
1. the artifact hash you computed yourself equals the `sha256` recorded in the logged leaf, when you pass `--sha256`;
2. `leaf_hash` equals SHA-256 of `0x00` followed by the leaf payload;
3. the audit path folds from that leaf, at its index, in a tree of `tree_size` leaves, up to the root the signed tree head names;
4. the signed tree head's Ed25519 signature verifies under the context `eformogi-sth-v1:` against the published organization key;
5. the family's own signature over the leaf bytes verifies under the context `eformogi-receipt-sig-v1:` against the family public key carried in the proof, when the receipt was signed with a family key;
6. that family key's `key_id` is the `did:key` you get by deriving one from the public key shipped alongside it, so a proof cannot name one key and hand you another.

Checks 0, 1, 5 and 6 are skipped when their input is absent, and a skipped check is not a pass. Any failure exits non-zero and says which step failed. A proof whose leaf is newer than the latest signed tree head reports `pending` and exits non-zero rather than guessing.

It also prints one **advisory note**, which never changes the verdict: whether the family's key was established before or after the receipt was issued. Later is common and legitimate. `issued_at` is when the family sealed the record, so a record sealed before the family had an account, and every family's first signed receipt, will show a key that came afterwards. Treat it as context, not as a red flag.

What it does not check: whether the family later withdrew the receipt, which is only visible online today, and whether the signed tree head you hold is the one the rest of the world sees. For the second, compare the head against the public anchor repository yourself. That comparison is the whole reason the log is anchored outside our database.

## Get a proof and run it

Every verification page at `eformogi.com/verify/<receipt id>` carries a **Download proof (JSON)** link under the verdict. Save that file, then:

```sh
# the whole check, offline, on the file you downloaded
node verify-offline.js tr_8e59bb9641e8-proof.json

# same thing, with the hash of the document you are actually holding
node verify-offline.js tr_8e59bb9641e8-proof.json --sha256 <64 hex characters>

# pin the organization key yourself instead of trusting the copy in the script
curl -s https://eformogi.com/.well-known/did.json > did.json
node verify-offline.js tr_8e59bb9641e8-proof.json --jwk did.json
```

You can also fetch a proof directly, without the page:

```sh
curl -s "https://eformogi.com/api/receipt-proof?id=tr_8e59bb9641e8" > proof.json
node verify-offline.js proof.json
```

Exit codes: `0` verified, `1` a step failed or the leaf is not yet covered by a head, `2` bad usage or an unreadable file. Node 18 or newer, because Ed25519 comes from `node:crypto`.

## Try it with no network

You do not need a live site to see the verifier work. Vector [`v18-proof-four-steps-valid`](vectors/v18-proof-four-steps-valid.json) carries a real proof and its matching key and hash inline; pull those three fields out into their own files and you have exactly what "Download proof (JSON)" would have handed you:

```sh
node -e "
const v = require('./vectors/v18-proof-four-steps-valid.json');
require('fs').writeFileSync('tr_leaf5-proof.json', JSON.stringify(v.input.proof, null, 2));
require('fs').writeFileSync('did.json', JSON.stringify(v.input.public_jwk, null, 2));
console.log(v.input.sha256);
"
# fb1ec199d052a3ce6d141a28c2d706a51b99f09c2a8d61243062a046f06b68f1

node verify-offline.js tr_leaf5-proof.json --jwk did.json \
  --sha256 fb1ec199d052a3ce6d141a28c2d706a51b99f09c2a8d61243062a046f06b68f1
```

```
✓ receipt_id is the id inside the logged leaf (tr_leaf5)
✓ tree_size equals the signed head (8)
✓ artifact sha256 matches the logged leaf (fb1ec199d052a3ce6d141a28c2d706a51b99f09c2a8d61243062a046f06b68f1)
✓ leaf_hash = SHA256(0x00 || leaf_payload)
✓ inclusion proof verifies (leaf 5 of 8)
✓ STH Ed25519 signature verifies (did:web:eformogi.com#key-1)

VERIFIED: tr_leaf5 is in the signed receipt log (tree_size 8); check the head against the anchor repository yourself.
```

Now flip one hex digit in `audit_path[0]` of `tr_leaf5-proof.json` (vector [`v19-proof-tampered-path`](vectors/v19-proof-tampered-path.json) is that same proof with exactly this done) and run the identical command again:

```
✓ receipt_id is the id inside the logged leaf (tr_leaf5)
✓ tree_size equals the signed head (8)
✓ artifact sha256 matches the logged leaf (fb1ec199d052a3ce6d141a28c2d706a51b99f09c2a8d61243062a046f06b68f1)
✓ leaf_hash = SHA256(0x00 || leaf_payload)
✗ inclusion proof verifies (leaf 5 of 8)
✓ STH Ed25519 signature verifies (did:web:eformogi.com#key-1)

FAILED: this proof does not verify. Do not trust the receipt on the basis of this file.
```

One changed byte anywhere in the audit path breaks the fold from leaf to root, and the verifier says which step broke rather than which byte, because that is all a proof file can ever tell you.

## Run the conformance suite

`run-vectors.sh` feeds every vector in `vectors/` through the verifier and exits non-zero if any computed verdict differs from the verdict the vector expects. Vectors that expect a failure pass when the verifier correctly refuses, which is the half of a conformance suite that is easy to skip and expensive to skip.

```sh
sh run-vectors.sh        # one line per vector
sh run-vectors.sh -v     # every step of every vector
```

Chapter [10. Conformance](../10-conformance.md) says what each vector covers and what passing them entitles you to claim. Short version: say "passes N of the M vectors in version X", name the version, and do not say "certified", because nobody issues that today.

## Require the check in one call

Requiring the check costs an organization nothing: one link is free forever, with no account and no key.

```sh
curl -s "https://eformogi.com/api/verify-receipt?id=tr_09a14ac5e538"
```

The answer is JSON. `verified` is `true` when the id is a receipt the public ledger knows, and `kind` says which sort it is (`tr_` transcript, `ws_` work sample, `att_` attestation, and so on). `id` repeats the id you asked about. The other fields depend on the kind and carry no personal data. An unknown id answers 404 with `verified: false`. The receipt's place in the log is a second call, `GET /api/receipt-proof?id=<id>` (the inclusion proof, the signed head and, once stamped, the OpenTimestamps proof), and the published heads are `GET /api/tree-heads` (add `?all=1` for the last hundred), each with `anchor_github` and, once stamped, `anchor_ots`.

An organization that wants the log checked in its own code, not trusted, calls `check.js`, which makes those three calls and verifies the inclusion proof and the head signature locally with the same functions as the offline verifier:

```js
const { checkReceipt } = require('eformogi-verify-offline/check');
const r = await checkReceipt('tr_09a14ac5e538');
// r.ok, r.receipt, r.head, r.anchored_github, r.anchored_ots,
// r.what_it_proves, r.what_it_does_not_prove
```

From a shell: `node check.js tr_09a14ac5e538` prints the same object and exits 0 only when `ok` is true. `check.js` never follows a redirect, caps every response body at one mebibyte, and takes `{ fetchImpl, baseUrl }` so a test can hand it a fake network. `anchored_github` is the public API's report that the head was committed to the anchor repository; compare the head against that repository yourself if the difference matters to you. `anchored_ots` is `true` only when the head's OpenTimestamps proof commits to this exact head and names a Bitcoin block; pass `bitcoinHeaders` (`{ height: '<80-byte header hex>' }`) to check that block's header as well.

## What the check supports, in three sentences

When a check passes, these are the sentences it supports, and no more:

- This receipt is in the signed public log as of head {N}.
- This head is anchored at Bitcoin block {B}. (Only when the head's `.ots` proof is upgraded to a Bitcoin attestation.)
- This exact hash existed no later than block {B}. (Same condition.)

## What it does not prove

This page shows what a named adult signed that they saw, on a date, and what Eformogi read at its source on a date. It does not show that a person did any particular task today, and it is not a score.

A Record does not prove four things, and a reader should not take it to:

- **Account renting.** Someone other than the student can hold the account and add items. A signature shows an adult signed; it does not show that the account's holder is the person the page names.
- **Location spoofing.** A signature made with the code shown in a room shows that the signer held the code; a photo of the code, or a forwarded link, can reach the same state. No location is ever recorded.
- **Machine-written output.** An item's words, a picture or a link may have been produced by a machine. A signature shows an adult saw the thing, not how it was made.
- **Collusion between a signer and a student.** A signer can sign what they did not see. The record names the signer, the date and whether the signature came from the account's own address, so a reader can weigh it; it does not rank signers or compute a score.

The check also does not show whether the family later withdrew the receipt; that is visible online only (chapter 06, section 6.5).

## The offline path, flag by flag

```sh
node verify-offline.js proof.json --jwk did.json --ots sth.ots --bitcoin-header 850000:<80-byte header hex>
```

- `proof.json` is the file from `GET /api/receipt-proof?id=<id>` or the Download proof link. It carries the signed head (`sth`), so no separate head file is needed. The check folds the audit path to the head's root and verifies the head's signature.
- `--jwk` pins the organization key (a JWK or a whole `did.json`) instead of the copy built into the script.
- `--ots` checks an OpenTimestamps proof (default: the proof's own `anchor_ots`) against this exact head. A pending proof is reported as pending, not as a pass.
- `--bitcoin-header HEIGHT:HEX` checks that the proof's block commitment matches that block's 80-byte header, with the network off. Without it the block is named, not checked.
- `--sha256` checks the hash of the document you hold against the logged leaf.

An exported record (a family's export file) is checked by the repository's `scripts/import-record.js --export <file> [--jwk pub.jwk]`, which uses this verifier. Exit codes for every command: 0 verified, 1 not verified, 2 bad usage.

## The public key, and pinning it

The organization key is built into `verify-offline.js`, served at `https://eformogi.com/.well-known/did.json`, and mirrored in the public anchor repository under `keys/eformogi-org-key.jwk`. A built-in copy is a convenience, not a pin. To pin it out of band, get the key from a channel you trust that is not this site (the anchor repository at a commit you have recorded, or a copy a colleague handed you on paper), keep it in your own configuration, and pass it every time: `--jwk your-copy.jwk`, or `checkReceipt(id, { jwk })`. A verifier that fetches the key from the same place it fetches the proof proves only that the two agree.

## Publishing to npm is the founder's act

This directory is installable from a checkout without publishing. Putting it on the npm registry is a founder act, with the founder's own npm login and two-factor code. The command, which nothing in this repository runs:

```sh
cd spec/verifier && npm publish --access public
```

## Install as a package

This directory is also an npm package: `eformogi-verify-offline`, version 0.1.0, Apache-2.0, Node 18 or newer, no dependencies. `verify-offline` is its command, `index.js` is its programmatic face, and `npm test` runs the conformance suite. Until it is published to the npm registry, install it from a checkout or from the files served on this page:

```sh
# from a checkout of the repository
npm install ./spec/verifier
npx verify-offline proof.json
npx eformogi-check tr_09a14ac5e538

# from this site, with no clone: the package manifest, the two source
# files, the runner, and the vectors listed under Files below
mkdir verify-offline && cd verify-offline && mkdir vectors
for f in package.json index.js verify-offline.js run-vectors.sh; do curl -sO "https://eformogi.com/spec/verifier/$f"; done
# then fetch the vectors listed under Files below into vectors/, one curl per file, and run: npm test
# (with an empty vectors/ directory the runner refuses to report a pass over nothing and exits 1)
```

## Use from a program

```js
const fs = require('node:fs');
const { verifyProof } = require('eformogi-verify-offline');

const proof = JSON.parse(fs.readFileSync('tr_09a14ac5e538-proof.json', 'utf8'));
const result = verifyProof(proof, { sha256: '<hash of the artifact you hold>' });
// result.verified  true only when every step passed
// result.pending   true when no signed head covers the leaf yet
// result.receipt_id  the id inside the LOGGED LEAF (null when unreadable), never the file's own label
// result.steps       [{ ok, name, detail? }, ...] in the order the CLI prints them
// result.notes       advisory sentences that never change the verdict
```

Options: `jwk` (an Ed25519 public JWK, or a whole DID document such as `/.well-known/did.json`; defaults to the published organization key embedded in the verifier) and `sha256`. Two edges, stated so nobody has to discover them: a proof passed as a string that is not valid JSON comes back as a result whose first step ("proof is a JSON object") failed, with the parse error as its detail, rather than as an exception; an unusable `jwk` (neither a JWK nor a DID document, a DID document with no usable Ed25519 key, or one with no verification method matching the key the tree head names) throws, because that is the caller's own input and not a fact about the proof. The module also exports the primitives the chapters specify, `canonicalize`, `buildLeafPayload`, the per-prefix derivations (`deriveTr`, `deriveCr`, `deriveAtt`, `deriveWs`, `deriveWn`, `deriveWl`), `didKeyFromPublicJwk`, `buildKbPayload`, `leafHash`, `merkleRoot`, `verifyInclusion`, `verifySth`, `verifyContextSig`, and `verifyCredentialProof`, so an implementation can derive an id or check a signature against the reference before it publishes anything. Nothing in the module reads the network, the environment, or the file system.

## Write your own

The specification, not this file, is normative. If your implementation and this verifier disagree, at least one of them is wrong, and the chapters decide which. Reuse the file under Apache-2.0, port it to your language, or read it as a worked example and throw it away. The vectors are the part that keeps everyone honest.

## Files
