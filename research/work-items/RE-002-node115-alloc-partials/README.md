RE-002 · node #115 partial alloc/core windows rebuilt: Arc make_mut and drop_slow of the connector Config, a JoinHandle output drop, Vec<String>::clone
=====================================================================================================================================================

- Component ID: rust-core and rust-alloc dependency code (issue 11390, part of 3929); owner foundation, unchanged.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  The captured binary is never executed.
- Claim status: observation for the byte comparisons and the target facts; inference for the stand-in types and
  for the build-context explanations below. Partial for #11390: no gate change.
- Scope: three complete `.text` FDEs that were registered only as partial "unmatched same-extent candidate"
  windows, and one unregistered FDE (0x2e8a280) that the first one calls through the GOT.

What this packet shows
----------------------

Four FDEs (857 bytes) equal compiled Rust 1.95.0 functions of the probe in [probe/](probe/) outside 23
relocation fields; 768 bytes are raw-equal. 21 fields are equal (allocator entry points, `memcpy`,
`handle_error`, `handle_alloc_error`, `_Unwind_Resume`, the `Vec<String>` drop guard 0x22fabb0 and the
make_mut-to-drop_slow GOT call, whose destination 0x2e8a280 is the probe's own `drop_slow`). Two are
`registered`: the destination is an already registered window of the same standard-library function, but the
probe's own copy of that callee has a different body (layout stand-ins):
`Arc::clone_from_ref_in` 0x15c2b10 (493 B, probe 329 B) and the map `drop_in_place` 0x2e8ac00 (953 B, probe
1,037 B). The prior rows are kept in records.json under `replaces`; each prior body still differs outside the
new relocation fields.

| FDE | Bytes | Probe function | Prior candidate and difference | Window |
| --- | ---: | --- | --- | --- |
| 0x2de7030 | 167 | `drop_in_place::<Poll<Result<Result<(), ThinError>, JoinError>>>` | `Poll<Result<Result<(), io::Error>, JoinError>>`: differs from +0x65 on, where the node tail-calls the vtable slot | replaces node115-i3929-hse2-2de7030 (rust-core) |
| 0x15ae6e0 | 267 | `Arc::<Config>::make_mut`, Config of 0x90 bytes | T of 0xe8 bytes (alloc 0xf8) | replaces node115-i3929-hse2-15ae6e0 (rust-alloc) |
| 0x2e8a280 | 107 | `Arc::<Config>::drop_slow` | none (unregistered FDE) | new (rust-alloc) |
| 0x2323810 | 316 | `<Vec<String> as Clone>::clone` | `add r14, 0x18` before `inc rbx` at +0x66 | replaces node115-i3929-hse2-2323810 (rust-alloc) |

Target observations, re-derived by [verify.py](verify.py):

- 0x2de7030 returns at once when the byte at +0 is non-zero (the `Poll` tag). When the word at +8 is zero it
  takes the pointer at +0x10, returns if it is null, and otherwise tail-jumps through the first slot of the vtable
  that pointer's first word names (`mov rax, [rbx]; jmp [rax]`), which is how `anyhow::Error` drops itself.
  When +8 is non-zero, +0x10/+0x18 is a nullable `Box<dyn Any + Send>`: vtable drop, then `_rjem_sdallocx` with
  the vtable size and alignment. Inference: `Poll<Result<anyhow::Result<()>, JoinError>>`, the output of polling a
  tokio `JoinHandle<anyhow::Result<()>>`, with the `JoinError` id (`NonZeroU64`) at +8 as the niche of the Ok
  variant. The crates are not established by this packet; the probe uses layout stand-ins.
- 0x15ae6e0 is `Arc::make_mut` for an `ArcInner` of 0xa0 bytes (memcpy of 0x90 bytes). Its shared-count case
  calls 0x15c2b10, registered as `Arc::clone_from_ref_in` for the hyper-fork `HttpConnector` Config, and releases
  the old value through GOT slot 0x64dfd80, which holds 0x2e8a280. RE-009-node115-http-client-new found it
  called from `HttpClient::new`.
- 0x2e8a280 is that `drop_slow`: when the word at ArcInner+0x30 is non-zero it drops ArcInner+0x38 by a direct
  call to 0x2e8ac00 (registered B-tree map drop glue), then decrements the weak count and frees 0xa0 bytes.
- 0x2323810 clones a vector of 24-byte owned byte buffers. Its element loop executes `inc rbx` before
  `add r14, 0x18`. In the same probe build `Vec<Vec<u8>>`, `Vec<PathBuf>` and `Vec<OsString>` compile to the
  reverse order, and their body equals the prior candidate outside relocation fields; only `Vec<String>` gives the
  node's order. Inference: the element type is `String`.

Build-context inferences
------------------------

Two code choices depend on where code is compiled, not on the types. Both were found by trying builds; the
packet records the build that reproduces the node, not proof of the node's crate graph.

- The node calls `drop_slow` from `make_mut` through a GOT slot, but `drop_slow` calls its field destructor
  directly. The probe reproduces this when `make_mut` is instantiated in the final crate and `drop_slow` comes
  from an upstream rlib (position-independent, default visibility), while the field destructor is a local
  instance inside that rlib. A single-crate build calls `drop_slow` directly (5 instead of 6 bytes).
- With the `GlobalAlloc` impl in the final crate, the landing pad of 0x2de7030 calls an out-of-line
  `<Box<dyn Any + Send> as Drop>::drop` (136 bytes in all). With the impl in an upstream crate, as
  tikv-jemallocator's is, the deallocation is inlined into the landing pad as in the node (167 bytes).
- Config's map value type is a stand-in (`Vec<String>`) chosen so that the map destructor stays out of line;
  with `Vec<u8>` it is inlined into `drop_slow`. The real key and value types are not known.

Reproduce
---------

    bash research/work-items/RE-002-node115-alloc-partials/build.sh OUT
    python3 -B research/work-items/RE-002-node115-alloc-partials/tools/packet.py research/work-items/RE-002-node115-alloc-partials --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-002-node115-alloc-partials/verify.py

rustc 1.95.0, opt-level 3, overflow checks, v0 symbol names. `probe/dep.rs` is an rlib with 1 codegen unit;
`probe/main.rs` is linked with ThinLTO across both crates, with 1 and 16 codegen units. The tools are those of
[RE-002-node115-core-drop-partials](../RE-002-node115-core-drop-partials/README.md), with `any_registered_callee`
set so a callee may resolve to a registered window of the same function whose body the probe does not reproduce.
Nothing is downloaded. [offline.log](offline.log) has the raw output.
