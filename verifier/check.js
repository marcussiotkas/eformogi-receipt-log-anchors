#!/usr/bin/env node
/**
 * spec/verifier/check.js
 *
 * The one-call check for an organization that requires a receipt. It asks
 * the public API three questions and then answers the one that matters
 * itself: it verifies the inclusion proof and the signed tree head LOCALLY
 * with the same pure functions as verify-offline.js. Nothing the server
 * says about "verified" is taken on trust.
 *
 *   const { checkReceipt } = require('eformogi-verify-offline/check');
 *   const r = await checkReceipt('tr_09a14ac5e538');
 *   // { ok, receipt, head, anchored_github, anchored_ots,
 *   //   what_it_proves, what_it_does_not_prove }
 *
 * Command line:  node check.js <receipt id> [--base-url https://eformogi.com]
 * Exit codes:    0 ok, 1 not ok, 2 bad usage.
 *
 * Dependency-free (Node 18 or newer). It never follows a redirect and it
 * caps every response body. Copyright 2026 Eformogi, Inc. Licensed under
 * the Apache License, Version 2.0.
 */

'use strict';

const core = require('./verify-offline.js');

const DEFAULT_BASE_URL = 'https://eformogi.com';
const MAX_BODY_BYTES = 1024 * 1024;
const TIMEOUT_MS = 15000;

// The honest sentences. {N} is the tree size of the head, {B} a Bitcoin block height.
const PROVES_LOG = 'This receipt is in the signed public log as of head {N}.';
const PROVES_ANCHOR = 'This head is anchored at Bitcoin block {B}.';
const PROVES_HASH = 'This exact hash existed no later than block {B}.';

const NOT_PROVEN_LEAD = 'This page shows what a named adult signed that they saw, on a date, and what Eformogi read at its source on a date. It does not show that a person did any particular task today, and it is not a score.';
const NOT_PROVEN_ITEMS = Object.freeze([
  '**Account renting.** Someone other than the student can hold the account and add items. A signature shows an adult signed; it does not show that the account\'s holder is the person the page names.',
  '**Location spoofing.** A signature made with the code shown in a room shows that the signer held the code; a photo of the code, or a forwarded link, can reach the same state. No location is ever recorded.',
  '**Machine-written output.** An item\'s words, a picture or a link may have been produced by a machine. A signature shows an adult saw the thing, not how it was made.',
  '**Collusion between a signer and a student.** A signer can sign what they did not see. The record names the signer, the date and whether the signature came from the account\'s own address, so a reader can weigh it; it does not rank signers or compute a score.',
]);
const WHAT_IT_DOES_NOT_PROVE = Object.freeze([NOT_PROVEN_LEAD, ...NOT_PROVEN_ITEMS]);

const fill = (tpl, vars) => tpl.replace(/\{(\w)\}/g, (_, k) => String(vars[k]));

function normalizeBase(baseUrl) {
  const u = new URL(baseUrl || DEFAULT_BASE_URL);
  const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) throw new Error('baseUrl must be https');
  return u.origin;
}

// One GET: no redirect, a capped body, a timeout. Returns { status, json }.
async function getJson(fetchImpl, url, maxBytes) {
  const ac = typeof AbortController === 'function' ? new AbortController() : null;
  const timer = ac ? setTimeout(() => ac.abort(), TIMEOUT_MS) : null;
  try {
    const res = await fetchImpl(url, { method: 'GET', redirect: 'manual', headers: { accept: 'application/json' }, ...(ac ? { signal: ac.signal } : {}) });
    const status = Number(res && res.status);
    if (res && (res.redirected === true || res.type === 'opaqueredirect' || (status >= 300 && status < 400))) {
      throw new Error(`refused a redirect from ${url}`);
    }
    const declared = Number(res.headers && typeof res.headers.get === 'function' ? res.headers.get('content-length') : NaN);
    if (Number.isFinite(declared) && declared > maxBytes) throw new Error(`response body over ${maxBytes} bytes`);
    let text = '';
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > maxBytes) { try { await reader.cancel(); } catch { /* ignore */ } throw new Error(`response body over ${maxBytes} bytes`); }
        chunks.push(Buffer.from(value));
      }
      text = Buffer.concat(chunks).toString('utf8');
    } else {
      text = await res.text();
      if (Buffer.byteLength(text, 'utf8') > maxBytes) throw new Error(`response body over ${maxBytes} bytes`);
    }
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    return { status, json };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function result(over) {
  return {
    ok: false, receipt: null, head: null, anchored_github: false, anchored_ots: false,
    what_it_proves: [], what_it_does_not_prove: [...WHAT_IT_DOES_NOT_PROVE], ...over,
  };
}

/**
 * checkReceipt(id, { fetchImpl, baseUrl, jwk, bitcoinHeaders, maxBytes })
 * jwk pins the organization key (default: the key built into the verifier).
 * bitcoinHeaders is { height: '<80-byte header hex>' } to check an OpenTimestamps block offline.
 * Never throws for a bad receipt; throws only for unusable arguments.
 */
async function checkReceipt(id, opts = {}) {
  const rid = String(id || '').trim().toLowerCase();
  if (!/^[a-z0-9_-]{1,64}$/.test(rid)) throw new Error('a receipt id is required');
  const fetchImpl = opts.fetchImpl || (typeof fetch === 'function' ? fetch : null);
  if (!fetchImpl) throw new Error('no fetch available; pass fetchImpl');
  const base = normalizeBase(opts.baseUrl);
  const maxBytes = Number.isInteger(opts.maxBytes) && opts.maxBytes > 0 ? opts.maxBytes : MAX_BODY_BYTES;
  const q = encodeURIComponent(rid);
  const fail = (reason, over) => result({ reason, ...over });

  let rec; let prf; let heads;
  try {
    rec = await getJson(fetchImpl, `${base}/api/verify-receipt?id=${q}`, maxBytes);
    prf = await getJson(fetchImpl, `${base}/api/receipt-proof?id=${q}`, maxBytes);
    heads = await getJson(fetchImpl, `${base}/api/tree-heads?all=1`, maxBytes);
  } catch (err) {
    return fail(String(err && err.message || err));
  }

  const receipt = rec.json && typeof rec.json === 'object' ? rec.json : null;
  if (rec.status !== 200 || !receipt || receipt.verified !== true) {
    return fail('the receipt is not known to the public API', { receipt });
  }
  const proof = prf.json;
  if (prf.status !== 200 || !proof || typeof proof !== 'object') {
    return fail('no log entry for this id, so there is no inclusion proof to check', { receipt });
  }
  if (proof.status === 'pending') {
    return fail('no signed tree head covers this receipt yet; check again after the next head', { receipt });
  }

  // The check itself, locally. Same function, same key as verify-offline.js.
  const jwk = opts.jwk || core.ORG_PUBLIC_JWK;
  let local;
  try { local = core.verifyProofSteps(proof, jwk, undefined, { bitcoinHeaders: opts.bitcoinHeaders || {}, ots: undefined }); }
  catch (err) { return fail(`the proof could not be checked: ${err.message}`, { receipt }); }
  if (!local.verified) {
    const bad = local.steps.find((s) => !s.ok);
    return fail(`the proof does not verify: ${bad ? bad.name : 'unknown step'}`, { receipt, steps: local.steps });
  }
  if (local.receipt_id !== rid) {
    return fail('the proof is for a different receipt than the one asked about', { receipt, steps: local.steps });
  }

  // The published head with the same size and bytes as the one the proof folds to.
  const list = heads.json && Array.isArray(heads.json.tree_heads) ? heads.json.tree_heads
    : (heads.json && heads.json.sth ? [heads.json] : []);
  const pub = list.find((h) => h && h.sth && h.sth.tree_size === proof.sth.tree_size
    && h.sth.root_hash === proof.sth.root_hash && h.sth.signature === proof.sth.signature) || null;
  const head = { ...proof.sth, published: !!pub };

  const anchoredGithub = !!(pub && typeof pub.anchor_github === 'string' && pub.anchor_github);
  let anchoredOts = false;
  let otsInfo = null;
  const otsB64 = (pub && pub.anchor_ots) || proof.anchor_ots;
  if (otsB64) {
    const r = core.verifyOtsProof(Buffer.from(String(otsB64), 'base64'), core.sthOtsDigestHex(proof.sth), opts.bitcoinHeaders || {});
    if (r.ok && r.status === 'bitcoin') {
      const att = r.attestations.find((a) => a.type === 'bitcoin');
      anchoredOts = true;
      otsInfo = { bitcoin_height: r.bitcoinHeight, header_checked: !!(att && att.headerChecked) };
    }
  }

  const proves = [fill(PROVES_LOG, { N: proof.sth.tree_size })];
  if (anchoredOts) {
    proves.push(fill(PROVES_ANCHOR, { B: otsInfo.bitcoin_height }), fill(PROVES_HASH, { B: otsInfo.bitcoin_height }));
  }
  return result({
    ok: true,
    receipt,
    head,
    anchored_github: anchoredGithub,
    anchored_ots: anchoredOts,
    ...(otsInfo ? { ots: otsInfo } : {}),
    what_it_proves: proves,
  });
}

module.exports = {
  checkReceipt, WHAT_IT_DOES_NOT_PROVE, PROVES_LOG, PROVES_ANCHOR, PROVES_HASH, DEFAULT_BASE_URL, MAX_BODY_BYTES,
};

if (require.main === module) {
  const argv = process.argv.slice(2);
  const bi = argv.indexOf('--base-url');
  const baseUrl = bi >= 0 ? argv[bi + 1] : undefined;
  const id = argv.find((a, i) => !a.startsWith('-') && argv[i - 1] !== '--base-url');
  if (argv.includes('--help') || argv.includes('-h') || !id) {
    const out = argv.includes('--help') || argv.includes('-h') ? console.log : console.error;
    out('usage: node check.js <receipt id> [--base-url https://eformogi.com]');
    out('exit codes: 0 the receipt is in the signed public log, 1 it is not or could not be checked, 2 bad usage');
    process.exit(argv.includes('--help') || argv.includes('-h') ? 0 : 2);
  }
  checkReceipt(id, { baseUrl }).then((r) => {
    console.log(JSON.stringify(r, null, 2));
    process.exit(r.ok ? 0 : 1);
  }, (err) => { console.error(err.message); process.exit(2); });
}
