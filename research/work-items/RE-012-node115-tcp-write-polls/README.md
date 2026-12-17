# RE-012 | TCP write polls 0x5ab5be0 and 0x2b7a290: relocation-qualified matches

Network transport (net_utils TCP stream writer). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independent Rust only. The node was never run.

## Result

| Function | #115 extent | Bytes | Earlier rebuild | This rebuild | LSDA call sites |
|---|---|---:|---:|---:|---:|
| `Stream::write_body` poll | `[0x5ab5be0,0x5ab6cdc)` | 4,348 | 3,819 ([chunk-write](../RE-012-node115-chunk-write/README.md)) | 4,348 | 43, equal |
| `Stream::write_timed` poll, body inlined | `[0x2b7a290,0x2b7b523)` | 4,755 | 3,027 ([greeting-write](../RE-012-node115-greeting-write/README.md)) | 4,755 | 47, equal |

[replay.py](replay.py) checks the following for both functions, and [offline.log](offline.log)
records the output of [reproduce.sh](reproduce.sh):

- Two fresh target directories per workspace give identical object bytes, relocation lists
  and LSDA tables ([write-body.rebuilt.hex](write-body.rebuilt.hex),
  [write-timed.rebuilt.hex](write-timed.rebuilt.hex)).
- The rebuilt STT_FUNC has the length of the complete #115 FDE.
- The LSDA call-site table (offsets, lengths, landing pads, actions) is equal row for row.
- Every byte outside the relocation fields of the post-LTO object is equal: 3,984 of 4,348
  and 4,277 of 4,755 bytes are raw equal before placement. The remaining bytes lie in 111 and
  118 four-byte PC32, PLT32, GOTPCREL and GOTTPOFF fields. The three GOTTPOFF fields belong
  to `mov reg, [rip+x@GOTTPOFF]` loads of Tokio's runtime context. A static link rewrites
  them to `mov reg, imm32` (initial-exec to local-exec relaxation). The replay applies that
  rewrite to the three opcode bytes before each field and requires the result to be equal.
- Placing the target's field values gives the target bodies exactly
  ([write-body.placed.hex](write-body.placed.hex), [write-timed.placed.hex](write-timed.placed.hex)).
  Flipping any placed or relaxed byte breaks equality.
- Each relocation symbol maps to one target referent and each target referent to one symbol:
  65 and 67 distinct referents ([records.json](records.json)). Independent checks bind:
  - GOT slots that the target names by dynamic symbol: `memcpy`;
  - PLT stubs named by their JUMP_SLOT: `_Unwind_Resume`;
  - 21 and 23 direct calls or jumps land on #115 FDE starts;
  - the other referents lie in `.rodata` and `.data.rel.ro`.

The windows `node115-fp-chunk-write-5ab5be0` and `node115-fp-greeting-write-2b7a290` now use
the placed bodies. The old extent-mismatch windows are kept as their `prior_candidate`. This
covers two function bodies, their operand bindings and their LSDA call-site tables. Callees,
data contents and the full CFI programs are not claimed here.

## Reconstruction

[wire/src/lib.rs](wire/src/lib.rs) models the stream writer and
[lu/src/lib.rs](lu/src/lib.rs) the shared timeout wrapper. The two workspaces
[body/](body/Cargo.toml) and [timed/](timed/Cargo.toml) differ only in the driver crate
`user`: which futures it instantiates, its codegen-unit count and the "company" functions
described below. [sys/](sys/Cargo.toml) builds the vendored `tikv-jemalloc-sys` 0.6.1 sources
with the configuration of a Linux build (`cfg(prefixed)`) and without the C library, because
only the post-LTO objects are compared. [link.sh](link.sh) is the stand-in linker that keeps
those objects.

Source shapes the bytes depend on:

- `write_body(&mut self, payload, wait: Option<f64>, compress: bool)` builds a
  `(Cow<[u8]>, u8)` pair: `Cow::Owned(lz4_flex::block::compress_prepend_size(payload))` with 1,
  or the borrowed payload with 0. The compression time is recorded through an inlined
  `compressed(raw, encoded, seconds)` method, with `lu::elapsed(started)` as an argument.
- The frame is `u32::try_from(len)?`, a `Vec::with_capacity(len + 5)`, the big-endian length,
  the flag byte and the body, sent in `chunks(4_000_000).enumerate()`. Each chunk is an
  `async` block awaited through `lu::transfer(operation, wait.unwrap_or(20.0), "tcp_chunk").await??`.
- `lu::transfer` and `lu::connect` forward to one `measure` future that wraps
  `tokio::time::timeout` and returns its output unchanged. A wrapper that inspects or records
  the result produces a different state layout.
- `write_timed` computes the compression predicate with non-short-circuit `&` over
  `len > 1024` and the two port tests, then awaits `write_body`. With a second caller
  (`write_raw`) the body stays a separate poll (0x5ab5be0). With `write_timed` as its only
  user, LLVM inlines it (0x2b7a290).

## Build recipe for large async polls

The source alone does not fix these bodies. With the source above, the following decide
the result, and the same recipe is the starting point for the other polls of this family.

1. Thin LTO, `overflow-checks = true`, opt-level 3, Rust 1.95.0, lz4_flex 0.14.0 with
   default features, Tokio 1.53.1 and anyhow 1.0.86.
2. The global allocator must reach jemalloc through `_rjem_*` symbols. With the
   unprefixed system allocator LLVM treats `malloc` as a known allocation function, and
   the frames and cleanups change.
3. The poll is instantiated in the crate that instantiates the future (`user` here), so the
   codegen units of that crate matter, not those of `wire`. Generic standard library helpers
   used by the poll (`alloc::raw_vec`, `Vec` growth and extend, anyhow construction) are
   placed in their own units. Which of them share the poll's unit changes register
   allocation and cleanup folding.
4. "Company" functions in `user` model the other users of those helpers in the node's much
   larger crate: Vec fills, extend, resize and split_off on several element types, and
   other anyhow templates. Varying their number and the codegen-unit count (1 to 5) and
   comparing about 30 to 40 builds of 15 seconds each found these bodies once the source was
   right. A useful signal that the source is right: at least about 97 percent of the
   mnemonics agree and the remaining differences are register choices or duplicated cleanup
   tails.

Negative results kept from the search:

- Fat LTO, opt-level 2 or several codegen units for lz4_flex, a non-inline compression
  helper, an enum or two separate variables for the body, and a separate `let seconds` for
  the recorded time all move further away.
- In the search, no build without company functions gave either body.
- Observed while applying the recipe to the frame reader poll 0x5ab4390 (not claimed
  here): a poll whose address is taken keeps the return pointer in RAX, while the #115
  reader poll, which has only direct callers, does not. Drivers for such polls should await
  the future from ordinary async callers instead of taking the poll's address.

## Reproduce

```bash
bash research/work-items/RE-012-node115-tcp-write-polls/reproduce.sh
(cd research/work-items/RE-012-node115-tcp-write-polls && shasum -a 256 -c MANIFEST.sha256)
rm -rf work/wp-body-a work/wp-body-b work/wp-timed-a work/wp-timed-b
```

The builds need the cached crates.io sources of the two lock files (`cargo fetch` with
`--locked`) and the vendored sources under `src/`. The test
[tests/test_transport_tcp_write_polls_115.py](../../../tests/test_transport_tcp_write_polls_115.py)
replays the recorded fields offline.
