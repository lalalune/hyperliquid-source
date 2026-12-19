# RE-011: node #115 0x29710e0 is revm-context 41.0.0 `JournalInner<JournalEntry>::checkpoint_revert`, relocation-qualified, with all six relocation destinations checked

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011). Dependency attribution:
  `vendored-crates` (published revm-context 41.0.0, unmodified).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Coordinates are
  ELF virtual addresses; ends are exclusive. The node is never executed.
- Source commit / reference commit: origin/main `49f22a9a53`. Published crates only
  (revm-context 41.0.0, revm-context-interface 41.0.0, bytes 1.11.1, tikv-jemallocator 0.6.0
  and their locked dependencies from the offline Cargo cache); no unlicensed or node source.
- Claim status: **observation** for the FDE extent, the relocation-qualified comparison,
  each decoded relocation destination and every control (re-derived by `verify.py`).
  **Inference** for the reading of the tag-12 test as the `None` niche of the draining
  iterator (stated below with its basis).
- Scope included: the complete FDE `0x29710e0..0x29712bc` (476 bytes) and the six
  relocation fields of the compiled body, with their #115 destinations. Excluded: the
  callers `0x296eb7e` / `0x296f08f` (in FDE `0x296e2b0..0x297013f`), the rest of the
  journal, and a window for any destination (three already have windows from other
  packets; `0x5be3400` and `0x635de30` stay unregistered, see Limitations).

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

## Reproduce

From the repository root (Linux x86-64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
cargo/rustc 1.95.0 `59807616e 2026-04-14`, offline Cargo cache with the locked crates):

    python3 research/work-items/RE-011-node115-journal-checkpoint-revert/verify.py            # ~2 s, static
    python3 research/work-items/RE-011-node115-journal-checkpoint-revert/verify.py --rebuild  # ~2 min, 4 cargo builds under work/
    (cd research/work-items/RE-011-node115-journal-checkpoint-revert && sha256sum -c MANIFEST.sha256)

The default mode reads only the pinned binary and the committed capture `object.json`.
It re-derives the FDE extent with `tools/fde_extents.py`, then runs the comparison with
`tools/byte_progress.compare`. It decodes the destinations from `.got`, `.plt`, `.rela.dyn`
and `.rela.plt` and runs every control. Finally it checks `records.json` and `bodies.bin`
byte for byte.

`--rebuild` runs `cargo +1.95.0 rustc --release --offline --locked --bin
re11_journal_revert_115 -- -Csave-temps` twice, in clean target directories. It requires
the two captures to be identical and equal to `object.json`. It then builds the two
configuration controls below. `--write` regenerates the outputs. `offline.log` holds
the raw output of both modes.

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

**Controls.**

- Corruption controls: 452 single-bit flips of non-relocation bytes, 6 omitted fields
  and 32 target shifts (±1..16 bytes) are all rejected.
- Configuration controls, built by `--rebuild`, show two properties of #115:
  - With bytes 1.12.2 (the Wave 6 lock), the body is still 476 bytes, but 7 non-relocation
    bytes differ (+354..+363). There, 1.12.2 passes the `Bytes` vtable drop the value of
    the data word (`mov rdi, [r15+0x30]`). #115 and 1.11.1 pass its address
    (`lea rdi, [r15+0x30]`, `&mut AtomicPtr`).
  - With the default system allocator, the body is 460 bytes and frees with `free(ptr)`.
    #115 uses jemalloc's sized `sdallocx`.

**Tag 12** (inference, from the byte match). `cmp al, 0xc` / `je` at `0x29711a5`
ends the backward walk. `part-evm-11` reads it as a stop marker. In the matched source,
it is the `None` niche of `Drain<JournalEntry>::next()` inside `.rev().for_each(..)`:
the published `JournalEntry` has 12 variants (tags 0 to 11). The compiled stock code
carries the same instruction.

## Implementation and comparison

There is no new Rust behaviour model. The harness is a build input only (MIT, 15 lines).
Raw comparison output: `records.json` (`comparison`, with raw and non-relocation
difference offsets) and `offline.log`.

Normalization: only the six relocation fields of the compiled object are masked. For the
`0x5be3400` destination check only, the TLS rewrite is also masked, after an exact byte
check of that rewrite. Two clean builds produced identical captures.

## Results and limitations

- One window, `node115-evm-journal-checkpoint-revert-29710e0`, 476 bytes, inline in
  `research/byte-windows.json` (component `evm`, dependency `vendored-crates`).
- `0x5be3400` (`JournalEntry::revert`, 1,865 bytes, `evm_owned` in
  `RE-011-node115-evm-mapped-inventory`) is not registered. `tools/byte_progress.compare`
  accepts TLSGD/GOTTPOFF relaxations but not TLSLD (kind 20) or DTPOFF32 (kind 21) fields.
  The foldhash TLS access is likely common in #115's hash-map code, so a reviewed,
  minimal `tlsld-ld-le` extension of the shared comparer would unblock this and similar
  windows.
- `_rjem_sdallocx` at `0x635de30` is identified by slot, call shape and the allocator
  control, not by body comparison.
- Not established: the node's codegen-unit count, its full revm feature set and Context
  type, or anything about the callers. No gate change is requested.

Next question: with a `tlsld-ld-le` relaxation in the shared comparer, register
`0x5be3400`. Then check whether the other `JournalInner` methods reached from the
callers (`checkpoint`, `checkpoint_commit`) reproduce from the same harness.
