# RE-007-node115-hip3-order-check-wire-id: the per-clearinghouse order admission check and its two copies

- Component: dex-registry, exchange, orderbook; dependencies: none. Issues: #3920, #3915, #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `df84a04458`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (1,662 bytes, 1,642 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2753840` | 554 | main | `per-clearinghouse order admission check (zero size, halted asset, risk check, HIP-3 user cap), mode byte at state +0xb99, first copy` |
| `0x5aed270` | 554 | main | `per-clearinghouse order admission check (zero size, halted asset, risk check, HIP-3 user cap), mode byte at state +0xb99, second copy` |
| `0x5aed4a0` | 554 | main | `per-clearinghouse order admission check (zero size, halted asset, risk check, HIP-3 user cap), mode byte at state +0x1709` |

Builds: `main` is `probe/Cargo.toml`, units as in its profile.

## What the function does

Read from the node code (offsets are observed, names are inferred). Arguments: result pointer, clearinghouse, `&user` (20 bytes), internal asset index, size, reduce-only flag, and on the stack a pointer to the exchange state.

- Size 0 without the flag: error tag 0x62. Asset in the `BTreeSet<u64>` at clearinghouse +0x4c8: error 0x75. The option at +0x378 is empty (`i64::MIN` in its first word): `Ok` (tag 0x1a2).
- Otherwise the risk check `0x4488820` gets the clearinghouse, a stack copy of the user, the asset, the flag and one byte of the state. That byte is at +0xb99 in `0x2753840` and `0x5aed270` and at +0x1709 in `0x5aed4a0`; this is the only difference between the three functions. A result other than `0x800000000000001b` becomes error 0xc8 with the wire id of the asset at +4 and the 32-byte result at +8.
- Then `Ok` if the length of the `BTreeSet<[u8; 20]>` at +0x110 is below the limit at +0x498 or the set contains the user, else error 0x177.

## What was open and how it closed

[RE-007-node115-hip3-order-check](../RE-007-node115-hip3-order-check/README.md) and [RE-007-i3920-order-admission-b99](../RE-007-i3920-order-admission-b99/README.md) had the same function at full length with two different bytes: `cmp r12, 0x2710; jae` instead of the node's `cmp r12, 0x270f; ja` in the inlined conversion of the asset index to its wire id. The harness here is the one of the first packet with one change: the conversion `wire` is in a crate of its own and calls a `#[cold]` function for the HIP-3 case.

- rustc emits `ja 0x270f` when the block of the small ids directly follows the test in the block order that instruction selection sees, and `jae 0x2710` when block placement inverts the branch later.
- With `wire` in the same crate the call is an `invoke` (the error value must be dropped if it unwinds), so the block that builds the error is not placed behind the inlined blocks. That form either has the wrong compare or swaps `eax` and `ecx`. When `wire` is a call until the ThinLTO link, it is known not to unwind, the call block continues with the error construction, and compare, registers and block order all agree.

So the node keeps this conversion in another codegen unit than the check. The crate boundary and the `#[cold]` function are build devices: they reproduce that, but the node may use a module boundary and a different hint. Other spellings of the small-id test (`asset < 10_000`, a match on `asset / 10_000`, `u16::try_from`) give the same bytes, so the spelling is not established.

Other devices: `#[inline(never)]` on the stand-in for `0x4488820`, function pointers in `main` as users, and an error enum with 380 or more variant slots whose names and payloads are invented except for the five that this function builds.

The component of each copy is that of the earlier rows for the same extent (lead owner or the owner of its callers); the real owner of the check is not established.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 2 referenced symbols: 1 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `l1::risk::check_cross` | `0x4488820` | position query, check_cross (RE-007-node115-position-queries) | different body: 98 bytes built, 452 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-hip3-order-check-wire-id/probe/Cargo.toml
python3 -B research/work-items/RE-007-node115-hip3-order-check-wire-id/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
