# RE-011: node #115 read precompile `0x0812` (`0x38e64b0`): partial source shape

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Status: PARTIAL. No byte window is registered or claimed.** The rebuilt callback
is 2,139 bytes against 2,191 in the target and is not byte-equal.

**Question:** what Rust shape produces the borrow-lend reserve read callback
`0x38e64b0..0x38e6d3f` (one FDE), stored for address `0x…0812`?

The behaviour of this body is already described by
[RE-004-bole-reserve-reply-115](../RE-004-bole-reserve-reply-115/README.md).
This packet only concerns the source shape needed for byte identity.

## Observations (all in `offline.log`)

- `verify.py --rebuild` reproduces `builds.json` and reports: the target body has
  2,191 bytes and 437 instructions; the k=2 build has 2,139 bytes and 424 instructions.
- Both bodies make the same 34 calls as a multiset (`calls_only_in_build` and
  `calls_only_in_target` are empty). The verifier maps each build relocation to one
  target callee or GOT slot, including: decoder `0x3897200`, `describe` `0x46de430`,
  `VecDeque::binary_search_by` `0x4556410`, `0x36a0b30` and `0x36a08b0` (direct),
  `0x36a09f0` through slot `0x64e8d50`, node-error conversion through slot `0x64e9570`,
  and `Bytes: From<Vec<u8>>` (bytes 1.11.1, `0x161cc70`) through slot `0x64df948`.
- The call order differs (block placement), and the register-insensitive
  instruction diff still has 277 lines.
- The target charges reply gas with saturating arithmetic (`mul; jo`; `cmovae`).
- Replaying the LLVM inliner on the ThinLTO after-import bitcode shows the node-error
  conversion inlined at the two early refusals (threshold 225) and kept as a call at
  the three `0xf1`/`0x0c` refusals (cold call site, threshold 45). The batch-3
  `spot_px` callback shows the same split, one cold site.

## Inferences

- Source shape that reproduces the call set (see `harness/src/main.rs`, `reserve`):
  token and reserve checks each return `Result<(), NodeError>` and are propagated
  with `?`; the reserve lookup and the three math results each convert their own
  `0xf1`/`0x0c` error. Separate cold conversion sites stay calls, and late
  SimplifyCFG sinking can merge them into the single call the target shows.
- `ctx.spot` and `ctx.bole` are read before the decoder call.
- The store is an enum of a ring (`VecDeque` of key and 0xb0-byte reserve, stride
  0xb8) and a `BTreeMap<u64, _>`; the ring search is one shared
  `binary_search_by` instance.
- The rate word is converted with a 32-bit `cvtsi2sd`, which fits an interprocedural
  range on the result of `0x36a0b30` (`/ 1e10`), so its body must be visible.
- The output uses bytes 1.11.1 `From<Vec<u8>>`, unlike the batch-3 callbacks.
- Crates in the harness only model codegen-unit and ThinLTO boundaries; the node is
  one crate with codegen units, so crate names mean nothing.

## Open (why the bytes still differ)

1. After the ring search the target reloads the store tag and fields. In this build
   the declaration of `binary_search_by` carries `memory(read)` (ThinLTO attribute
   propagation), so LLVM reuses the first load. The node evidently lacked that.
2. The supply rate: the target selects 0.0 for non-finite values as a float and
   clamps with a branch to `maxsd`/`minsd` before one saturating conversion. The
   build selects on the integer result. `clamp`, `max`/`min` and nested `if` were
   tried in scratch builds without success.
3. Stack frame `0x148` against `0x128`, register assignment and block order.

## Reproduce

`rustc 1.95.0`, release profile with thin LTO and overflow checks, `-Ccodegen-units=2`.

```sh
(cd research/work-items/RE-011-node115-reserve-read-0812-partial && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-reserve-read-0812-partial/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-reserve-read-0812-partial/verify.py --rebuild
python3 -m unittest tests.test_evm_reserve_read_0812_115
```

The `evm` identity gate stays false.
