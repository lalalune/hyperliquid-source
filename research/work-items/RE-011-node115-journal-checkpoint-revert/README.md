# RE-011: node #115 0x29710e0 is revm-context 41.0.0 `JournalInner<JournalEntry>::checkpoint_revert`, relocation-qualified, with all six relocation destinations checked; copies 0x4322f30 and 0x5463410 likewise

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011). Dependency attribution:
  `vendored-crates` (published revm-context 41.0.0, unmodified).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Coordinates are
  ELF virtual addresses; ends are exclusive. The node is never executed.
- Source commit / reference commit: origin/main `49f22a9a53` (match); release controls
  added on `9ec5f3d02e`. Published crates only (revm-context 41.0.0,
  revm-context-interface 41.0.0, bytes 1.11.1, tikv-jemallocator 0.6.0 and their locked
  dependencies from the offline Cargo cache; for the release controls, the revm 40.0.3 and
  43.0.3 crates from the same cache); no unlicensed or node source.
- Claim status: **observation** for the FDE extent, the relocation-qualified comparison,
  each decoded relocation destination and every control, including the two revm release
  controls (re-derived by `verify.py`). **Inference** for the reading of the tag-12 test as
  the `None` niche of the draining iterator, and for the cause of the 40.0.3 field shift
  (each stated below with its basis).
- Scope included: the complete FDE `0x29710e0..0x29712bc` (476 bytes) and its two
  byte copies, the FDEs `0x4322f30..0x432310c` and `0x5463410..0x54635ec` (476 bytes
  each), with the six relocation fields of each and their #115 destinations. Excluded: the
  callers `0x296eb7e` / `0x296f08f` (in FDE `0x296e2b0..0x297013f`) and those of the
  copies, the rest of the journal, and a window for any destination (seven already have
  windows from other packets; `0x5be3400` and `0x635de30` stay unregistered, see
  Limitations).

## Question and answer

Is the frame rollback `0x29710e0` that earlier packets modelled behaviourally
(`RE-011-node115-part-evm-11-proof`, `RE-011-node115-part-evm-13-proof`,
`RE-011-journal-revert-write-115`) node-specific code, or published revm?

It is the published revm-context 41.0.0 method, unchanged:

```rust
pub fn checkpoint_revert(&mut self, checkpoint: JournalCheckpoint) {
    let is_spurious_dragon_enabled = self.cfg.spec.is_enabled_in(SPURIOUS_DRAGON);
    ...
    self.depth = self.depth.saturating_sub(1);
    self.logs.truncate(checkpoint.log_i);
    self.selfdestructed_addresses.truncate(checkpoint.selfdestructed_i);
    if checkpoint.journal_i < self.journal.len() {
        self.journal.drain(checkpoint.journal_i..).rev()
            .for_each(|entry| entry.revert(state, Some(transient_storage), is_spurious_dragon_enabled));
    }
}
```

`harness/` instantiates it out of line for `JournalEntry` (a `#[no_mangle]` static function
pointer) and builds it with rustc 1.95.0. The post-ThinLTO body equals all 476 bytes of
the FDE outside six four-byte relocation fields.

Which revm release is vendored (issue #3918 lists 41.0.0 from the byte census against
40.0.3 from the fork audit)? Built with only the revm release changed, 40.0.3 and 43.0.3
reproduce neither `checkpoint_revert` nor `JournalEntry::revert` (`0x5be3400`); 41.0.0
reproduces both (see **Release controls**). 42.0.x could not be built offline (Limitations).

## Reproduce

From the repository root (Linux x86-64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
cargo/rustc 1.95.0 `59807616e 2026-04-14`, offline Cargo cache with the locked crates):

    python3 research/work-items/RE-011-node115-journal-checkpoint-revert/verify.py            # ~2 s, static
    python3 research/work-items/RE-011-node115-journal-checkpoint-revert/verify.py --rebuild  # ~2 min, 6 cargo builds under work/
    (cd research/work-items/RE-011-node115-journal-checkpoint-revert && sha256sum -c MANIFEST.sha256)

The default mode reads only the pinned binary and the committed capture `object.json`.
It re-derives the FDE extent with `tools/fde_extents.py`, then runs the comparison with
`tools/byte_progress.compare`. It decodes the destinations from `.got`, `.plt`, `.rela.dyn`
and `.rela.plt` and runs every control. Finally it checks `records.json`, `releases.json`
and `bodies.bin` byte for byte.

`--rebuild` runs `cargo +1.95.0 rustc --release --offline --locked --bin
re11_journal_revert_115 -- -Csave-temps` twice, in clean target directories. It requires
the two captures to be identical and equal to `object.json`. It then builds the two
configuration controls and the two release controls below. `--write` regenerates the
outputs. `offline.log` holds the raw output of both modes.

Build settings: `harness/Cargo.toml` profile `release` with opt-level 3, overflow
checks and `lto = "thin"`, and the default 16 codegen units. `harness/Cargo.lock` is the
Wave 6 lock (`RE-002-node115-rust-vendor-wave6-census`) pruned to this dependency set,
with bytes changed from 1.12.2 to 1.11.1. The global allocator is
`tikv_jemallocator::Jemalloc`.

## Evidence

**Extent.** `0x29710e0..0x29712bc` is one `.eh_frame` FDE of 476 bytes. The earlier
journal packet's 0x1e0 spacing ran four bytes past it, as `part-evm-11` noted.

**Comparison** (`records.json` → `records[0]`): 476 bytes, 454 raw-equal and 24 in
relocation fields; 452 of 452 non-relocation bytes are equal. Six fields, one per symbol:

| Field | Kind | Compiled symbol | #115 destination |
| --- | --- | --- | --- |
| `+0xb8` | GOTPCREL | `<JournalEntry as JournalEntryTr>::revert` | GOT `0x64e6d68` → `0x5be3400` (FDE `..0x5be3b49`, 1,865 B) |
| `+0x14e` | GOTPCREL | `_rjem_sdallocx` | GOT `0x64df4a0` → `0x635de30` (FDE, 165 B) |
| `+0x1a9` | PLT32 | `drop_in_place<vec::Drain<JournalEntry>>` | `0x29e1c30` (FDE, 94 B) |
| `+0x1b1` | PLT32 | `_Unwind_Resume` | PLT `0x63f0a50` → `jmp [0x64ee178]`, JUMP_SLOT `_Unwind_Resume` |
| `+0x1cd` | PLT32 | `drop_in_place<alloy_primitives::Log>` | `0x29ed2b0` (FDE, 57 B) |
| `+0x1d8` | GOTPCREL | `core::panicking::panic_in_cleanup` | GOT `0x64df4c0` → `0x1680cab` (FDE, 20 B) |

Each compiled symbol decodes to one destination, and the six destinations are distinct.

**Destination bodies** compiled by the same link (`destination_bodies`):

- `0x29e1c30`, `0x29ed2b0` and `0x1680cab` are relocation-qualified equal to the compiled
  `drop_in_place<Drain<JournalEntry>>` (90/94 raw), `drop_in_place<Log>` (53/57) and
  `panic_in_cleanup` (12/20). Other packets already register them as
  `node115-revm-w18-29e1c30`, `node115-dep-i3918-evm-logdata-drop-29ed2b0` and
  `node115-std-1680cab`.
- `0x5be3400` has the compiled `JournalEntry::revert`'s length, 1,865 bytes.
  1,657 bytes are raw-equal. Every other byte lies either in a relocation field or in the
  exact psABI TLS local-dynamic → local-exec rewrite of its one foldhash per-hasher-seed
  access: `48 8d 3d <TLSLD> e8 <__tls_get_addr>` at +1033 became
  `66 66 66 64 48 8b 04 25 00 00 00 00`. Both DTPOFF32 fields hold the one local-exec offset
  -0x578.
- `0x635de30` is not compared. A local gcc 13.3.0 build of tikv-jemalloc-sys 0.6.1 gives a
  152-byte `_rjem_sdallocx`, against 165 bytes. The call site
  `0x2971264..0x2971279` passes `(ptr, cap << 5, 0)` through `r13`, which is loaded from
  GOT `0x64df4a0` at `0x297122b`. That is jemalloc's sized `sdallocx` with zero flags,
  as `tikv_jemallocator::Jemalloc::dealloc` emits for 8-byte alignment.

**Two more copies** (`records.json` → `records[1]`, `records[2]` and `copies`). The same
compiled body is relocation-qualified at two other single FDEs of 476 bytes, which the
evm inventories reach from the execution loop `0x433e7a0` and from `0x54647c0`
(`RE-001-node115-evm-broadcaster/inventory.tsv`). `RE-011-journal-revert-write-115`
listed them as byte copies of the revert body.

| Copy | Raw-equal | `+0x1a9` drain drop | `+0x1cd` `Log` drop | Other four fields |
| --- | --- | --- | --- | --- |
| `0x4322f30..0x432310c` | 453/476 | `0x41ca020` (94 B, 90/94 raw) | `0x4355f10` (57 B, 53/57 raw) | as for `0x29710e0` |
| `0x5463410..0x54635ec` | 455/476 | `0x5820920` (94 B, 91/94 raw) | `0x5632ee0` (57 B, 54/57 raw) | as for `0x29710e0` |

In each copy the GOT fields reach the same slots and destinations as in `0x29710e0`
(`0x64e6d68` → `0x5be3400`, `0x64df4a0` → `0x635de30`, `0x64df4c0` → `0x1680cab`), the
`_Unwind_Resume` call goes to the same PLT entry, and the two direct calls go to that
copy's own drop helpers. Each copy's six destinations are distinct. Its two drop helpers
are relocation-qualified equal to the compiled `drop_in_place<Drain<JournalEntry>>` and
`drop_in_place<Log>`; other packets register them as `node115-revm-w18-41ca020`,
`node115-dep-i3918-evm-logdata-drop-4355f10`, `node115-revm-w18-5820920` and
`node115-dep-i3918-evm-logdata-drop-5632ee0`. The corruption controls below run for each
copy as well.

**Controls.**

- Corruption controls: 452 single-bit flips of non-relocation bytes, 6 omitted fields
  and 32 target shifts (±1..16 bytes) are all rejected, at each of the three copies.
- Configuration controls, built by `--rebuild`, show two properties of #115:
  - With bytes 1.12.2 (the Wave 6 lock), the body is still 476 bytes, but 7 non-relocation
    bytes differ (+354..+363). There, 1.12.2 passes the `Bytes` vtable drop the value of
    the data word (`mov rdi, [r15+0x30]`). #115 and 1.11.1 pass its address
    (`lea rdi, [r15+0x30]`, `&mut AtomicPtr`).
  - With the default system allocator, the body is 460 bytes and frees with `free(ptr)`.
    #115 uses jemalloc's sized `sdallocx`.

**Release controls** (`releases.json`, built by `--rebuild`). Each changes only the
harness's `revm-context` pin. `cargo update --offline -p revm-context --precise` then
moves exactly the six revm crates that the release pins in its own `Cargo.toml`;
`verify.py` checks those six versions in each control's lock. Three journal functions,
each compared with its #115 FDE:

| revm release (revm-* crates) | `checkpoint_revert` `0x29710e0` (476 B) | `JournalEntry::revert` `0x5be3400` (1,865 B) | `drop_in_place<Drain<JournalEntry>>` `0x29e1c30` (94 B) |
| --- | --- | --- | --- |
| 41.0.0 (all six 41.0.0): the harness | relocation-qualified | equal outside fields and the LD→LE rewrite | relocation-qualified |
| 40.0.3 (bytecode 11.0.1, context 18.0.3, context-interface 19.0.3, database-interface 12.1.1, primitives 24.0.1, state 12.0.1; no other lock change) | 476 B; 3 non-relocation bytes differ (+0x1a, +0x25, +0x38) | 1,472 B | relocation-qualified |
| 43.0.3 (bytecode 43.0.0, context 43.0.3, context-interface 43.0.2, database-interface 43.0.1, primitives 43.0.0, state 43.0.1; the lock also moves alloy-eip7928 to 0.4.13 and phf, phf_generator, phf_macros, phf_shared to 0.14.0, and adds triomphe 0.1.17) | 508 B | 1,917 B | 316 B |

The three 40.0.3 differences are the displacements of the three `JournalInner` field
accesses: `movzx eax, byte ptr [rdi + 0x12e]` at +0x17 (the spec byte), and
`mov rax, [rdi + 0x120]` / `mov [rdi + 0x120], rax` at +0x22 / +0x35 (`depth`). #115 and
41.0.0 use +0x126 and +0x118. Inference for the 8-byte shift: between the two releases,
`TransientStorage` changed from `HashMap<(Address, StorageKey), StorageValue>` (revm-state
12.0.1 `types.rs`) to `TransientStorage(AddressMap<StorageKeyMap<StorageValue>>)` (revm-state
41.0.0), and the `JournalEntry::revert` transient arm changed with it (`remove_value` /
`insert_value`); in revm-context, `src/journal/inner.rs` changed only in `tload`/`tstore`.
In 43.0.3, `JournalEntry::CodeChange` gains `had_code_hash` and `had_code: Option<Bytecode>`
(inference: the drain drop now has a `Bytecode` to drop, hence 316 bytes). Observed on the
build box, not re-derived by `verify.py`: its crates.io index cache lists revm
40.0.0..40.0.3, 41.0.0, 42.0.0, 42.0.1 and 43.0.0..43.0.3, and revm-context 41.0.0 as
the only 41.x release.

Earlier evidence points the same way from other angles:
`RE-011-node115-revm-version-locations` (panic `Location` records: 41.0.0 fits 120 of
120, 40.0.3 fits 100, 43.0.3 fits 45) and `RE-002-node115-tokio-revm-journal-probe`
(`JournalEntry::revert` line/column pairs 15/15 for context-interface 41.0.0, 1/15 for
19.0.3, 0/15 for 43.0.2, from different harnesses, without a body match). What these
controls add is a byte-level comparison in which only the revm release changes: the
41.0.0 build is relocation-qualified, and the 40.0.3 build differs in three
non-relocation bytes of the same 476-byte body.

**Tag 12** (inference, from the byte match). `cmp al, 0xc` / `je` at `0x29711a5`
ends the backward walk. `part-evm-11` reads it as a stop marker. In the matched source,
it is the `None` niche of `Drain<JournalEntry>::next()` inside `.rev().for_each(..)`:
the published `JournalEntry` has 12 variants (tags 0 to 11). The compiled stock code
carries the same instruction.

## Implementation and comparison

There is no new Rust behaviour model. The harness is a build input only (MIT, 15 lines).
Raw comparison output: `records.json` (`comparison`, with raw and non-relocation
difference offsets), `releases.json` (per release: lock changes and, per function, lengths
and difference offsets) and `offline.log`.

Normalization: only the six relocation fields of the compiled object are masked, at each
copy. For the `0x5be3400` destination check only, the TLS rewrite is also masked, after an
exact byte check of that rewrite. Two clean builds produced identical captures.

## Results and limitations

- Three windows of 476 bytes each (1,428 bytes), inline in `research/byte-windows.json`
  (component `evm`, dependency `vendored-crates`), all with source `bodies.bin`:
  `node115-evm-journal-checkpoint-revert-29710e0` (`records[0]`),
  `node115-evm-journal-checkpoint-revert-4322f30` (`records[1]`) and
  `node115-evm-journal-checkpoint-revert-5463410` (`records[2]`).
- `0x5be3400` (`JournalEntry::revert`, 1,865 bytes, `evm_owned` in
  `RE-011-node115-evm-mapped-inventory`) is not registered. `tools/byte_progress.compare`
  accepts TLSGD/GOTTPOFF relaxations but not TLSLD (kind 20) or DTPOFF32 (kind 21) fields.
  The foldhash TLS access is likely common in #115's hash-map code, so a reviewed,
  minimal `tlsld-ld-le` extension of the shared comparer would unblock this and similar
  windows.
- `_rjem_sdallocx` at `0x635de30` is identified by slot, call shape and the allocator
  control, not by body comparison.
- revm release: 41.0.0 is the only release among 40.0.3, 41.0.0 and 43.0.3 that reproduces
  the two journal bodies, which rules out 40.0.3 for revm-context / revm-context-interface /
  revm-state. Not tested: 42.0.0 and 42.0.1 (listed in the index cache, sources not in the
  offline Cargo cache; downloading needs approval) and releases before 40.0.3. The release
  of crates other than these three (for example the revm-precompile fork) is not settled here.
- Not established: the node's codegen-unit count, its full revm feature set and Context
  type, or anything about the callers. No gate change is requested.

Next question: build `checkpoint_revert` and `JournalEntry::revert` from revm 42.0.0 /
42.0.1 once their sources are approved for the offline cache. With a `tlsld-ld-le`
relaxation in the shared comparer, register `0x5be3400`. Then check whether the other
`JournalInner` methods reached from the callers (`checkpoint`, `checkpoint_commit`)
reproduce from the same harness.
