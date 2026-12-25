# RE-002 #11389: two partial vendored-crates windows of node #115 rebuilt with tokio 1.53.1 and layout stand-ins

- Component ID: `foundation`, dependency `vendored-crates` (tokio 1.53.1 mpsc sender drop glue; hashbrown `RawIntoIter` drop as instantiated by std `HashMap::into_iter`)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: project-authored harness (MIT) in `harness/`: tokio 1.53.1 (features `full`) and tikv-jemallocator 0.6.0 from the offline registry of the box (no download), rustc 1.95.0 (59807616e 2026-04-14), std's hashbrown; message and element types are layout stand-ins (not upstream source)
- Claim status: observation (byte comparison of complete FDEs against independently compiled bodies, relocation destinations re-resolved from the binary) plus stated inferences and unknowns
- Scope: the partial rows `node115-i3929-hse2-29e5a30` and `node115-i3929-hse2-2c88f60`, and the negative results below for 0x14e2080, 0x16f6460, 0x16f2b70, 0x2ac30e0 and 0x2ca6960. No gate change.

## Question

Of the 65 `vendored-crates` windows still partial on origin/main (scan in `work/`, same rule as `tools/byte_progress.compare`), which differ from their candidate only because the candidate was built with another tokio release or another element type, and can be rebuilt from sources already on the box?

## Evidence

- 0x2c88f60 (213 B, `drop_in_place::<UnboundedSender<T>>`): the hse2 candidate (tokio 1.44.2) differs in 9 non-relocation bytes. Two causes: tokio 1.44.2 `AtomicWaker::take_waker` releases with `fetch_and(!WAKING)` (`lock and [r14+0x110], ~2`) where 1.53.1 uses `swap(WAITING)` (`xor ecx,ecx; xchg [r14+0x110], rcx`, as in #115), and the candidate's block holds 296-byte messages (`lock or [rax+0x2510]`) where #115 has `[rax+0x110]`: the block header follows 32 slots of 8 bytes, so T is 8 bytes.
- 0x29e5a30 (214 B, `<RawIntoIter<T> as Drop>::drop`): the candidate differs only in the element size (#115 `imul rax, rcx, 0xd8`, `add r15, -0xd80`, candidate 0xa8) and the dropped field offset (#115 `add rdi, -0xc0`: the element drop is one call at element +0x18). Its callee 0x29ef890 is registered by `RE-002-node115-state-map-drop` as the account-override drop, and `RE-002-node115-rpc-build-partials` matched `RawTable<(Address, AccountOverride)>` (0xd8 elements) next to it.

## Method

`harness/` builds one `src/main.rs` as three binaries (16, 8 and 4 codegen units, per-package profile overrides): `UnboundedSender<Box<u64>>` send and drop with the receiver released in the separate crate `harness/stub` (so `Arc<Chan<_>>::drop_slow` is instantiated upstream and called through the GOT, as at 0x2c89004), `UnboundedSender<M288>` send and drop (M288: 288 bytes with drop glue, local to the binary), and `HashMap<[u8; 20], V192>::into_iter` dropped early (V192: 192 bytes, out-of-line `Drop`). `build.py` (the matcher of `RE-002-i11389-tokio-metrics-spawn`, unchanged apart from `config.json`) extracts 464 tokio, hashbrown and harness bodies from the post-ThinLTO objects and compares them with every registered #115 window of equal length that is not relocation-qualified, and with every unregistered complete `.text` FDE. Every relocation field must resolve to the kind of target its relocation names, and each compiled callee to one #115 address.

## Result

| Window | Bytes | Raw-equal | Function | Matched body | Replaced candidate |
| --- | ---: | ---: | --- | --- | --- |
| 0x29e5a30 | 214 | 208 | hashbrown `<RawIntoIter<(K, V)> as Drop>::drop`, 216-byte elements | 16 codegen units (also 4 and 8) | hse2, 3 non-relocation differences |
| 0x2c88f60 | 213 | 194 | tokio 1.53.1 `drop_in_place::<UnboundedSender<T>>`, 8-byte T | 8 codegen units | hse2, 9 non-relocation differences |

2 replacement windows, 427 B, both relocation-qualified, 402 B raw-equal, 7 relocation fields, 0 callee conflicts. Destinations (census.json): 0x29e5a30 calls 0x29ef890 (registered account-override drop) and `_rjem_sdallocx` through the GOT; 0x2c88f60 calls 0x2ccf910 (registered tokio `list::Tx::find_block`), 0x5a8c3e0 (registered tokio channel `Arc::drop_slow`) twice through the GOT, `_Unwind_Resume` and `panic_in_cleanup`. Two clean rebuilds give identical `bodies.bin` and `bodies.json` ([offline.log](offline.log)). `verify.py`: 6 one-byte mutations rejected, both replaced candidates still partial with their recorded difference counts, registry rows point at this packet with `prior_candidate` kept.

## Inferences

- The element type of 0x29e5a30 is probably `(Address, AccountOverride)` (216 bytes, value drop at +0x18), from the callee and the neighbouring `RawTable<(Address, AccountOverride)>` windows. The harness compiles a stand-in with the same size and drop work, not that type.
- The message type of 0x2c88f60 is 8 bytes; which type is not determined.

## Unknowns and limitations (negative results kept)

- **Tx::send 0x14e2080 and 0x16f6460 (618 B each, not registered).** The 4-unit `chan::Tx::<M288, _>::send` body is equal to both outside relocation fields (586 B raw-equal) and its other destinations resolve (find_block inlined, `drop_in_place::<T>` of the message at 0x14d4620 / 0x16f1eb0 on the unwind path). But #115 copies the message into the slot with `memmove` (GOT slot 0x64df568 is the `memmove` GLOB_DAT entry), and the compiled body calls `memcpy`. The rustc 1.95.0 IR gives the by-value argument `dead_on_return noalias readonly`, so LLVM emits a direct `memcpy` of the argument; a `Cell<u64>` field or `PhantomPinned` in the message does not change this (development builds, not committed). The callee differs, so these rows stay partial. Their original candidate (tokio 1.45.1) also differs in `take_waker` (`fetch_and` against `swap`).
- **Where the `memmove` does not come from (round 6, [memmove-check.log](memmove-check.log)).** Not from the tokio release: 1.44.2, 1.52.3 and 1.53.1, the releases whose sources are on the box, all store the message with `ptr::write(ptr, MaybeUninit::new(value))` in `Block::write`, and none uses `ptr::copy` or `copy_nonoverlapping` in `block.rs`, `list.rs` or `chan.rs` (other releases were not checked: no download). Not from the caller: the four #115 call sites (0x15afb06 and 0x15b0206 to 0x14e2080, 0x16d3186 and 0x16d3f26 to 0x16f6460) follow the inlined `UnboundedSender::send` semaphore step (`lock cmpxchg` on chan +0x1c0) and pass a 288-byte stack temporary, filled with `memcpy` (GOT 0x64df508). Not from the profile settings tried: the harness at debug 2 or line-tables-only, LTO fat or off, opt-level 2, overflow checks off, debug assertions on, and 1, 4 or 16 codegen units always calls `memcpy` (or inlines `Tx::send` into its caller). Inference: LLVM in the #115 build could not prove the slot and the by-value argument disjoint, which is when MemCpyOpt makes a forwarded copy a `memmove`. Why remains unknown, so the rows stay partial.
- **0x16f2b70 (619 B, UnboundedSender drop for a 288-byte message):** the harness emits `<chan::Tx as Drop>::drop` out of line (574 B at 4 units) and a 78 to 211 B `drop_in_place`, not the single inlined 619 B body. Not reproduced.
- **0x2ac30e0 / 0x2ca6960 (69 B, `tokio::fs::read` future drop):** in tokio 1.53.1 the 69-byte `read_spawn_blocking::{closure}` drop has its state byte at +0x38 and the `JoinHandle` at +0x28, where #115 has +0x58 and +0x48. The future type is a different one (not `read::<&str>`). Not matched.
- Exception tables are not compared. The codegen-unit counts are a build device, not a claim about the node's setting.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-002-i11389-tokio-mpsc-partials/build.py --build --match   # rustc 1.95.0, offline registry
python3 research/work-items/RE-002-i11389-tokio-mpsc-partials/verify.py                  # committed files + pinned binary only
```

`--build` writes to `work/i11389-tmpsc-target`. Raw output: [offline.log](offline.log).
