# RE-008 · #3926 · Same-extent rebuild of the consensus ancestor walk (0x2e20b00)

- Component ID: consensus
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Worker slot: consensus-3926 (2026-12-24). MIT.
- Claim status: observation (placed bytes) plus bounded inference (source shape)
- Scope included: the single 1,519-byte FDE body `0x2e20b00..0x2e210ef`.
  Excluded: callers, helper windows, the Once/LazyLock initializer, and any whole-node claim.

**Can the ancestor walk that step2-b left 2 bytes short (1,517 vs 1,519) be rebuilt
at the target extent?** Yes. [walk.rs](walk.rs) compiles to a 1,519-byte
STT_FUNC. With its 16 RELA fields placed at the observed addresses, it is
byte-identical to the target body. The unlinked bytes differ only inside those
fields: 1,455/1,519 raw-equal bytes, 64 relocation bytes and 0
non-relocation differences. This supersedes the
[step2-b](../RE-008-node115-i3926-step2-b/) extent-mismatch row with the same id.

## Reproduce

From the repository root, with local rustc 1.95.0 (`59807616e`, LLVM 22.1.2), Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7 on Linux x86-64:

```sh
export RUSTC=$(rustup which rustc)   # absolute 1.95.0 path
p=research/work-items/RE-008-node115-c3926-ancestor-walk-match
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --compare
python3 -O -B "$p/verify.py" --compare
```

The verifier imports the step2-b packet as a library: target capture and FDE/xref
checks, RELA placement, the offline x86 interpreter, native fixtures
([cases.rs](../RE-008-node115-i3926-step2-b/cases.rs)) and the mutation controls.
It pins `verify.py`, `oracle.py`, `cases.rs` and `walk.rs` by SHA-256. Only
`walk.rs` is replaced. The flags are the same as step2-b:
`--edition=2024 -O -Coverflow-checks=yes -Crelocation-model=pie --emit=obj
--crate-type=cdylib -Clto=thin -Ccodegen-units=16`. No Cargo resolution and no
registry crates. Scratch output goes to `work/c3926-ancestor-walk-match/`. Only the
synthetic Rust fixture binary executes natively. There is no captured execution,
network access, chain action or key use.

## Evidence

The body, three E8 callers (`0x2e0808b`, `0x2e1439e`, `0x2e1e156`), FDE at
`0x11b24f4`, GOT/dynamic slots and initial Once state are re-checked by the step2-b
`capture()` before comparison. [records.json](records.json) keeps the full target, unlinked,
and placed bytes for all four bodies, plus every RELA operand. It also holds the
`walk_relocations` mask used by the byte window, object hashes, the four-unit
negative control, branch coverage and the four controls.
[cases.jsonl](cases.jsonl) holds the 332 per-case results.

### What closed the 2-byte gap

The step2-b candidate and the target diverged in two places. This packet traces
each one to a specific IR difference:

1. **Store+0x2d0 hoist.** The target loads the zero-key round with the other
   loop-invariant Store words at entry, after the pending-map fields and before
   `committed` (`0x2e20b73`). It does this only when the zero round is evaluated
   eagerly inside the lookup (`block.map_or(store.zero, Block::round)`), so
   LICM sees the load inside the loop before jump threading moves the zero path out.
2. **Tag reuse on the empty-transaction edge.** The target jumps from `0x2e20da8`
   to `0x2e20fdd` with the `block+0x18` tag still in RAX, so it does not reload
   the tag there. The LTO-stage IR showed that this reuse (GVN load PRE) is blocked
   only by a `lifetime.end` of the escaped 32-byte search-key copy. In step2-b that
   copy is the by-value call temporary, and it dies after `Block::round`. Here the
   lookup takes `&Key`, tests the zero key on the caller's key and searches a
   block-scoped copy `k`. That copy dies before the round load, the PRE fires,
   and the block pointer stays in R13 as in the target.
3. **Frame-slot and store order.** Forcing the LazyLock in `walk`'s miss arm
   (not inside `lookup`) gives the target's spill choices. Moving set insertion
   into an inlined helper puts the loop key at `rsp+0xc0` and the transaction key
   at `rsp+0xe0`. Passing the key by reference keeps the entry copy's store order
   (`xmm1` to `0xd0` first).

Each step was checked against the target body. Intermediate variants and their
residual diffs (2,4,24 and 240 lines) were transient and are not retained.

### Comparison and controls

| Whole function | Raw bytes equal | Placed bytes equal | RELA fields |
|---|---:|---:|---:|
| 0x2e20b00 walk | 1,455/1,519 | **1,519/1,519** | 16 |
| 0x24c5ba0 ring search | 457/477 | 477/477 | 5 |
| 0x1c89780 recursive insertion | 2,339/2,499 | 2,499/2,499 | 40 |
| 0x246fa80 set release | 811/849 | 835/849 | 6 |

The helper rows are the same as in step2-b and gain no new window. In the release
helper the two pairs of independent moves are still reversed. All 1,519
single-position low-bit flips of the placed walk break equality. The interpreter
transfer graph now pairs every control transfer at identical addresses. Across
332 fixtures the target, placed object and native Rust agree on result, keys and
ordered allocation/Once events: 120 accept, 212 reject, 26 conditional sites
reached and 24 taken both ways. The two remaining edges at `0x2e20d2f` and
`0x2e20de1` are forced separately, as in step2-b. All four target-instruction and
Rust-source mutations change an observed outcome. These mutations alter the
saturating round, the extra-QC link, the cold LazyLock force and the equality
test. The same source with four codegen units gives a 1,043-byte walk, which is
retained as a negative control.

The window is registered in
[consensus-3926-dec24.json](../../byte-windows/consensus-3926-dec24.json) under
the existing id `node115-consensus-ancestor-walk-2e20b00`. The id stays the same,
but the comparison is now offset-aligned with a relocation mask. The step2-b
`candidate.json` shard stays listed, because the swarm shard merge only appends
shards. Its single extent-mismatch row is emptied and a `superseded_by` pointer is
added, and its MANIFEST digest is refreshed. Its `walk.hex`, `records.json`,
`walk.rs` and the other files are unchanged. That packet's own `--compare` now
reports `candidate.json` drift by design.

## Results and limitations

- One FDE moves from `unmatched-extent` to relocation-qualified: 1,519 bytes, 0
  non-relocation differences. The PC32 fields that target the Once state and data
  bases are placed and checked, not masked blind.
- The source shape (by-reference lookup, block-scoped key copy, eager `map_or`) is
  inferred from codegen. It is one source that reproduces the bytes, not
  recovered original text. Semantics are unchanged from step2-b and are bound by
  the same fixtures.
- This is a bounded finite-chain reconstruction. The LazyLock initializer, panic
  data, unwinding and the original build remain open. No progress gate is requested.
- Next question: the 10,646-byte `0x25fbb90` compact consensus error encoder,
  the remaining consensus extent mismatch.
