# Design note: Phase 17 — hybrid post-quantum audit signing

Status: **ACCEPTED** (2026-12-03). All four decisions in §8 approved as
recommended.
Branch: `phase-17-pqc-audit` (from `main`).
Roadmap: hardening item (crypto-agility); not yet listed in ROADMAP.md.

## 1. Problem

`rk-audit`'s tamper-evidence rests on one asymmetric primitive: Ed25519
(`rk-audit/src/key.rs`), signing a SHA-256 hash of each sealed batch
(`rk-audit/src/chain.rs`, trailer `v2`). A cryptographically relevant quantum
computer (CRQC) breaks Ed25519's discrete-log assumption and can forge a
signature without the private key. SHA-256 itself is not meaningfully
weakened (Grover's algorithm is a quadratic, not exponential, speedup, and
NIST treats SHA-256 as already adequate against a quantum adversary) — only
the signature scheme is at risk. This phase addresses that one scheme, not
the hash chain, which is unaffected.

**What this is and is not.** No CRQC exists today, and nothing in the
current round of PQC news (NSA/CISA/industry statements on 2026-12-02,
Anthropic's theoretical "galactic" quantum attack on ML-KEM/ML-DSA lattice
structure published 2026-11-30) changes that: the Anthropic result needs
over 21,000 logical qubits and is explicitly impractical, and no public
claim says RSA, ECC or Ed25519 has actually been broken. This is forward
hardening, not an incident response. It is also a narrower threat than
"theft of the audit signing key by host root," which `docs/threat-model.md`
already lists as out of scope with a hardware-backed key as future work:
key theft lets a forger sign with the real key today; a broken signature
scheme lets a forger sign **without** any key, only once a CRQC exists. The
two residual risks are independent and this phase addresses only the
second.

**Why now, if there is no urgency:** unlike "harvest now, decrypt later"
for encrypted traffic, a forged audit batch has no stored-ciphertext window
to exploit retroactively — forgery requires a CRQC budget at the moment of
forging. So the audit log is not at risk until a CRQC exists, which gives
room to land this as deliberate, reviewed hardening rather than a rushed
swap, consistent with the project's existing crypto-agility posture (the
trailer already carries a format version, `v`, and the verifier already
supports pinning multiple keys across a rotation, `Expect.keys`).

## 2. Acceptance criteria

1. A batch can carry, in addition to its Ed25519 signature, a second
   signature from a post-quantum scheme over the same hash, with the
   algorithm named explicitly in the trailer (no implicit "whatever this
   build happened to use").
2. With hybrid mode on for a segment, a trailer missing the PQC signature,
   or whose PQC signature does not verify, is rejected exactly like a bad
   Ed25519 signature is today — never silently accepted because the
   classical signature alone still checks out.
3. Every batch sealed under rk 0.3.1's trailer `v2` (Ed25519 only) still
   verifies unchanged: no existing log is invalidated, no existing test in
   `rk-audit/src/chain.rs` changes.
4. Turning hybrid mode on or off is a per-segment, operator-visible choice
   (a CLI flag at sensor start), not a silent runtime default flip.
5. `cargo test -p rk-audit` and `cargo deny check` both pass with the new
   dependency.

## 3. What exists today

| Area | Status |
|---|---|
| Signing | `AuditKey` (`rk-audit/src/key.rs`): one Ed25519 keypair, seeded from `getrandom`, stored 0600 at `--audit-key` (default `/var/lib/rk/audit.key`), public half published unencrypted at `<path>.pub`. `sign()`/`verify()` are fixed `[u8; 64]` / `[u8; 32]` |
| Batch hash | `batch_hash_v2` (`chain.rs`): `SHA-256("rk-audit-v2" ‖ prev ‖ seq ‖ count ‖ records)`. `trailer_hash` dispatches on the trailer's `v` field; an unrecognised `v` is already treated as "a writer never produced this, reject it" |
| Key rotation | Already supported: `Expect.keys: Vec<[u8; 32]>` lets a verifier pin several keys across history; a segment header names the key that signs it; an unpinned, unannounced key change is already a reported problem |
| CLI | `rk audit verify --pubkey FILE` (repeatable, for rotation), `rk-sensor --audit-key FILE` | | `off`/value/default via the existing `on_or_off` helper, same pattern as `--audit-dir`/`--metrics-addr` |
| Crate-level agility precedent | None yet for the signature scheme itself — only the hash form has been versioned (`v1` → `v2`, adding the record count) |

The schema is well set up for this change (versioned trailer, per-segment
key naming, multi-key pinning already a first-class verifier concept); what
is missing is room for a second, variable-length signature and public key,
since today's `[u8; 32]` / `[u8; 64]` are Ed25519-sized and hardcoded
through `SegmentHeader`, `Trailer`, `AuditKey` and `key::verify`.

## 4. Design

### 4.1 Algorithm: SLH-DSA, hybrid with Ed25519 — not ML-DSA, not a replacement

**SLH-DSA (FIPS 205) over ML-DSA (FIPS 204).** ML-DSA and ML-KEM both rest
on structured-lattice hardness; Anthropic's 2026-11-30 result is a
structural attack on exactly that family (impractical today, but it is a
genuine mathematical result against the newer assumption). SLH-DSA's
security reduces to hash-function hardness, the same assumption this
codebase already relies on everywhere (SHA-256 for the chain itself). For a
root-of-trust component meant to hold up for years, the better-understood,
more conservative assumption is worth more than SLH-DSA's worse
performance on two axes: signature **size** and signing **latency**. These
need to be judged separately, and only one of them turned out to be free.

- **Size** really is free here: SLH-DSA signatures run 7–17KB for the
  128-bit parameter sets (measured, see below), against ML-DSA-65's
  ~3.3KB. A signature is written once per sealed batch (≤256 records, at
  most once a second by default, `WriterOptions::default`), to a log file.
  17KB written once a second is nothing.
- **Signing latency is not free, and the first draft of this section
  wrongly assumed it was.** §4.5 measured the two 128-bit parameter sets
  directly against the real crate rather than reasoning about them: the
  small/slow variant, SLH-DSA-SHA2-**128s**, signs in ~654ms; the
  fast/bigger variant, SLH-DSA-SHA2-**128f**, signs in ~29ms (both verify
  in under 2ms either way; sizes 7856B vs 17088B). `rk-sensor` calls
  `Writer::seal()` **synchronously on the same thread that decodes every
  kernel event** (`rk-sensor/src/observe.rs`, `Observer::write` →
  `w.append`, inline, no queue in between) — a 654ms stall on that thread
  at every batch seal would risk exactly the ring-buffer/channel
  backpressure Phase 9 promises never happens. 29ms, inline, on a path that
  already does JSON serialisation and a SHA-256 hash per batch, is
  tolerable. So: **SLH-DSA-SHA2-128f**, chosen specifically so hybrid
  signing can stay synchronous and the existing "one seal, one trailer
  line" model does not need to change.

**Hybrid, not a swap.** Every hybrid batch carries both an Ed25519 and an
SLH-DSA signature over the same hash; both must verify. Ed25519 is mature
and effectively audited by its years in production everywhere; the
RustCrypto `slh-dsa` crate is pre-1.0 and explicitly states it has not been
independently audited (§8, decision 3). Hybrid means a bug in the new,
unaudited crate cannot by itself forge a batch — it would also need a break
of Ed25519, which is exactly the property crypto-agility is supposed to
buy. This also means hybrid mode costs nothing in available security versus
today even if the PQC side turns out to be flawed; it can only add
protection, never subtract it.

### 4.2 Trailer `v3`: a second, optional, explicitly-tagged signature

```jsonc
{"rk_batch":{
  "seq": 12, "records": 2, "prev": "<hex>", "hash": "<hex>",
  "sig": "<hex, 64B Ed25519>", "key_id": "..",
  "alg": "ed25519+slh-dsa-sha2-128f",
  "pqc_sig": "<hex, variable length>", "pqc_key_id": "..",
  "v": 3
}}
```

`alg`, `pqc_sig`, `pqc_key_id` are absent (`skip_serializing_if`) on a `v2`
trailer, so the serialised form of a non-hybrid batch is byte-identical to
today's. `Trailer` gains these as `Option<String>` fields; `hex64`'s fixed
`[u8; 64]` parse stays for `sig` (Ed25519 never changes size) and a new,
unbounded hex decode is used for `pqc_sig`.

**The hash commits to the algorithm tag.** `batch_hash_v3(prev, seq, count,
alg, records)` folds `alg` into the hash input (same reasoning as `v1` →
`v2` folding in the record count: a field that is not part of the hash
can be edited without invalidating the signature over the rest). This
means a `v3` trailer cannot be quietly relabelled from
`"ed25519+slh-dsa-sha2-128f"` to a weaker or absent algorithm without
breaking `hash` and failing verification, independent of the segment-level
check in §4.3.

### 4.3 No silent downgrade: hybrid is a segment-level, header-declared mode

A segment's header, not a single trailer, says whether hybrid mode is on
for everything in it — the same place a segment already names its Ed25519
key:

```jsonc
{"rk_segment":{
  "seq": 12, "prev": "<hex>", "key_id": "..", "public_key": "<hex>",
  "pqc_key_id": "..", "pqc_public_key": "<hex>"
}}
```

`pqc_key_id`/`pqc_public_key` are present only when the writer started that
segment with a PQC key loaded. The verifier's rule: **once a segment header
declares a PQC key, every batch in that segment must be `v3` with a
verifying `pqc_sig` under that key** — a `v2` trailer (or a `v3` trailer
with the PQC fields missing) inside a hybrid-declared segment is a problem,
exactly like a bad signature is today, not a silent fallback to
"classical signature alone was enough." This closes the actual downgrade
attack a CRQC-holding forger would want: get the verifier to accept a batch
on its Ed25519 signature alone by omitting the inconvenient PQC one. `Expect`
gains `pqc_keys: Vec<Vec<u8>>` (variable-length, unlike `keys: Vec<[u8;
32]>`) mirroring today's rotation pinning for Ed25519.

A segment without a PQC key in its header is unaffected and verifies
exactly as `v2` does today — this is how an un-migrated log, or a log from
a build without hybrid mode on, keeps working.

### 4.4 Key material and the CLI

`AuditKey` grows an optional second keypair (`Option<SlhDsaKeyPair>`
internally), generated the same way as the Ed25519 key (`getrandom`-seeded,
`load_or_create`'s existing 0600/0700/ownership checks reused unchanged,
not relaxed for the new key). Stored at a sibling path,
`<audit-key>.pqc` by default, published at `<audit-key>.pqc.pub`. Both the
seed format and the permission discipline follow `key.rs`'s existing
functions; nothing in `check_location`/`publish` is PQC-specific, so they
are generalised to take a key's byte representation rather than
duplicated.

CLI, following the existing `--audit-dir off|VALUE|default` convention
(`rk-sensor/src/main.rs`, `on_or_off`):

- `rk-sensor --audit-pqc-key FILE|off` (default **off** — opt-in, per §1's
  "no urgency" framing and the maintainer's preference from the earlier
  discussion in chat; revisit the default once the chosen crate has a
  release or two behind it).
- `rk audit verify --pqc-pubkey FILE` (repeatable, parallel to `--pubkey`,
  for PQC key rotation).
- `rk status` / `/metrics`' `rk_audit_info` gain `pqc_key_id` as a label
  when hybrid mode is on, matching how `key_id` is already exposed.

### 4.5 Sequencing

1. **This design note**, reviewed (§8) before any code.
2. **Crate validation in isolation** (done, 2026-12-03, before `slh-dsa`
   touched `rk-audit` at all): `cargo add slh-dsa` resolves to `0.1.0` (not
   the `0.2.0-rc.2` seen during research), whose own README/changelog
   confirm it targets "FIPS 205 Final" (migrated off the Initial Public
   Draft in this exact release) — resolves §8 decision 3's conformance
   question in `slh-dsa`'s favour. Ran the crate's own bundled ACVP test
   suite (`tests/acvp_keygen.rs`, `acvp_sig.rs`, `acvp_ver.rs`, real NIST
   vectors, 8.8MB, all 12 FIPS 205 parameter sets) against this project's
   Rust 1.98: all pass. One real fragility found and worth recording: with
   no lockfile, `cargo` resolves the crate's `signature` dependency to a
   newer pre-release (`2.3.0-pre.7`) that breaks the crate's own code
   (`CryptoRngCore` renamed) — pinning to `2.3.0-pre.4`, what `slh-dsa`
   0.1.0 actually declares, fixes it. Confirms this is a live, not
   hypothetical, instance of "pre-1.0, still moving."

   This step also caught the §4.1 latency mistake: direct measurement
   (sign/verify timing, both 128-bit parameter sets) showed the
   originally-proposed SLH-DSA-SHA2-128s would have stalled
   `rk-sensor`'s synchronous event-processing thread for ~654ms per batch
   seal. Corrected to SLH-DSA-SHA2-128f (~29ms) before any of this reached
   `rk-audit` — exactly what this validation step was for.
3. **`rk-audit` changes** (done, 2026-12-03): `AuditKey`, `Trailer`/
   `SegmentHeader`, `sign_batch`/`trailer_hash`/`verify`/`Expect` as above.
   Every pre-phase-17 test in `chain.rs` and `key.rs` passes unmodified (40
   tests total, including 8 new hybrid-specific ones covering every
   acceptance criterion in §6). `cargo clippy -p rk-audit --all-targets`
   and `cargo fmt -p rk-audit --check` both clean.
4. **Wiring** (done, 2026-12-03): `rk-sensor --audit-pqc-key FILE|off`,
   `rk-cli`'s `rk audit verify --pqc-pubkey`, the `rk_audit_info` metrics
   label. `rk-cli` (and `rk-audit`) verified the same way, locally
   (`cargo build/test/clippy/fmt -p rk-cli`, all clean; `rk-cli` needs no
   BPF toolchain). `rk-sensor` itself needs `libclang` for `rk-ebpf-common`'s
   bindgen, not available in this environment — verified by careful review
   and a clean `cargo fmt --check` (valid syntax) instead of a full local
   build; real CI (which has the full toolchain) is this file's first
   actual compile.

## 5. ABI and compatibility

Nothing in the kernel-facing ABI changes (`rk_hook`, `rk_event_type`,
`RK_ABI_VERSION`) — this phase is entirely within `rk-audit` and its two
callers. A `v2` log written by any rk release up to and including this one
keeps verifying under the unmodified `v2` path. A `v3` log is unreadable by
a verifier older than this phase (an unrecognised `v` is already, by
design, treated as "no writer I know produced this" — the same safe
failure a corrupted trailer gets today, not a crash).

## 6. Tests

| Criterion | Test |
|---|---|
| Hybrid round-trip | `pqc_sign_and_verify`: SLH-DSA alone, sign/verify, tamper the message and the signature independently |
| Ed25519 round-trip unaffected | existing `sign_and_verify` in `key.rs`, unmodified |
| Legacy `v2` batches still verify | existing `chain.rs` suite (`untouched_chain_verifies` et al.), unmodified, run as-is against the new code |
| Hybrid batch, both signatures valid | `hybrid_batch_verifies` |
| Hybrid batch, PQC signature missing | `hybrid_rejects_missing_pqc_signature` — a `v3` trailer with `pqc_sig` stripped, inside a segment whose header declares a PQC key, fails verification; this is the one Gemini's original ask did not name explicitly and is the actual security property being bought |
| Hybrid batch, PQC signature tampered | `hybrid_rejects_tampered_pqc_signature` |
| Hybrid batch, Ed25519 tampered, PQC valid | `hybrid_rejects_tampered_classical_signature` — confirms hybrid is AND, not OR |
| Algorithm tag tamper-evident | `hybrid_rejects_relabelled_algorithm` — changing `alg` in a `v3` trailer without re-signing breaks the hash |
| PQC key rotation | mirrors `signing_key_change_fails_unless_both_keys_are_pinned`, for `pqc_keys` |
| `cargo deny check` | run in CI with the new dependency; the crate's licence and advisory status are checked like every other dependency |

New criteria join `tests/traceability.toml` under phase 17.

## 7. Not in scope

- Theft of either signing key by host root (`docs/threat-model.md` §5,
  already out of scope; a hardware-backed key is separate future work and
  unaffected by which signature scheme is used).
- Hardware-backed or HSM-resident PQC keys.
- PQC for anything other than `rk-audit`'s batch signatures — in-transit
  (OTLP) or at-rest encryption, the release-signing key (`cosign`,
  `docs/releases.md`), and the legacy `rk-signing` action-proof signer are
  separate systems, out of scope here.
- Changing the default: hybrid mode ships opt-in; flipping the sensor's
  default to hybrid-on is a later decision once the chosen crate is past
  0.1 and has field exposure.
- ML-KEM / key establishment: this phase is about signatures only; nothing
  in `rk-audit` does key establishment.

## 8. Decisions requested from the reviewer

1. **SLH-DSA-SHA2-128f, hybrid with Ed25519 (never a replacement).**
   Approved 2026-12-03, amended from the originally-proposed 128s variant
   after §4.5's measurement showed 128s's ~654ms signing time would stall
   `rk-sensor`'s synchronous event thread; 128f signs in ~29ms. Recommended:
   §4.1's reasoning — hash-based assumption over lattice, hybrid means a
   flaw in the new crate cannot by itself defeat the log, and 128f keeps
   signing cheap enough to stay on the existing synchronous path with no
   architecture change. The alternative, ML-DSA-65, is smaller and faster
   still but rests on exactly the primitive family that just had a
   structural (if impractical) attack published against it.
2. **Opt-in by CLI flag, default off.** Recommended: consistent with how
   this project always lands new enforcement behind an explicit switch
   (AUDIT before ENFORCE elsewhere) and with the "no urgency, deliberate
   hardening" framing in §1. The alternative is defaulting it on once this
   phase ships, which would commit every fresh install to a pre-1.0,
   unaudited crate's behaviour immediately.
3. **Crate: RustCrypto's `slh-dsa 0.1.0`.** Settled 2026-12-03: `cargo add`
   resolves to `0.1.0`, not the `0.2.0-rc.2` seen during research (that is a
   separate, newer, still-prerelease line); `0.1.0`'s own changelog confirms
   it migrated from the FIPS 205 Initial Public Draft to the final standard,
   and its bundled ACVP test suite (real NIST vectors, all 12 parameter
   sets) passes. Pin `signature = "=2.3.0-pre.4"` in `rk-audit/Cargo.toml`
   (exact, not a caret range): a fresh resolve otherwise picks
   `2.3.0-pre.7`, which breaks `slh-dsa`'s own code
   (`CryptoRngCore`/`CryptoRng` rename) — a concrete instance of the
   pre-1.0 fragility this decision already expected in the abstract.
4. **`<audit-key>.pqc` as the new key's path, not a combined key file.**
   Recommended: keeps the existing Ed25519 key, its tests, and anyone
   already depending on `/var/lib/rk/audit.key`'s exact format completely
   untouched; the PQC key is purely additive.
