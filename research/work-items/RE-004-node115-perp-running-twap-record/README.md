# Display record of a running perpetual TWAP: both copies

- Component: assets; dependencies: none. Issues: #3908.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `07c559464f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,404 bytes, 2,172 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2a81a70` | 1,202 | main-u3 | `node115_perp_running_twap_record::twap::running_record` |
| `0x5182b60` | 1,202 | main-u3 | `node115_perp_running_twap_record::twap::running_record` |

Builds: `main-u3` is `harness/Cargo.toml`, 3 units.

**What the function does.** `fn(out: *mut Record, running: &Running, meta: &Meta) -> Record`: a running TWAP of a perpetual asset becomes the
0x78-byte record that is shown to its user. 0x2a81a70 and 0x5182b60 are the copies of two crates.

1. Eight numbers and three flags are copied out of the 0x68-byte running TWAP: asset +0, size +8, seconds (f64) +0x10, limit price +0x18,
   reduce-only +0x20, randomize +0x21, side +0x22, time +0x28, executed size +0x30, executed notional +0x38; the user is at +0x54.
2. Coin name: asset / 10000 must equal the dex index at metadata +0x50, asset % 10000 selects a 0x20-byte row (`Vec` at +0). The name is
   cloned; an unknown asset gives an empty string and no error.
3. Size and executed size: zero gives 0.0 and reads no metadata. Otherwise `n as f64 / 10^sz_decimals` (row byte +0x1d), and an unknown asset
   panics in `unwrap` at `l1/src/perp_meta.rs:163:38`.
4. Minutes: seconds * 1000 rounded, not finite gives 0, clamped to the u64 range, divided by 60000.
5. Executed notional / 1e6. Trigger is always absent (tag 2 at +0x30).
6. Limit price: zero means absent, otherwise `n as f64 / 10^(6 - sz_decimals)`; more than 6 size decimals panic in the subtraction at
   `l1/src/perp_meta.rs:287:28`.

Record offsets: limit price tag +0 and value +8, coin +0x10, trigger +0x28, size +0x38, executed size +0x40, executed notional +0x48, minutes
+0x50, time +0x58, user +0x60, side +0x74, reduce-only +0x75, randomize +0x76.

This completes the function that RE-004-node115-perp-twap-trigger left as a near miss (1192 of 1202 bytes) and agrees with the behaviour
described there. The callers are 0x2d32de0, 0x5a17dd0 and 0x5a18190 (RE-006-node115-twap-removal-event) among others.

**Observed**: offsets, constants, order of evaluation, panic locations. **Inferred**: the names of all fields (from the callers, the spot twin
0x2a81550 and the shape of the values).

**What the source shape shows.**
- The zero test stands outside of the conversion: `if sz == 0 { 0. } else { meta.sz_to_f64(asset, sz) }`. With the test inside, the zero of the
  size is written before the executed size is tested; the node writes it in both successors. The conversion is inlined from a function with
  `&Meta`, whose `noalias` scope declaration keeps the edge a block of its own until instruction selection.
- Minutes come before the notional, through a value type for the duration. The order of the fields copied out of the request is
  asset, size, side, reduce-only, seconds, randomize, limit price; this fixes the stack slots.

**Build devices**: 3 or more codegen units (6 are used here); `#[inline(never)]` on the function; `#[repr(C)]` on the inputs, whose real field
order in memory is what is compared. The padding words of the metadata and of the running TWAP are not used by this function.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 3 equal body; 3 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Panic locations in first-party files: the node names `l1/src/perp_meta.rs:163:38`, `l1/src/perp_meta.rs:287:28`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-perp-running-twap-record/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-perp-running-twap-record/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
