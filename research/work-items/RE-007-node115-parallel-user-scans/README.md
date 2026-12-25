# Parallel scans over all users: the leaf fold of the perp rows (0x3914040) and the bridge helper of the token holders (0x3ec09f0)

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c25b413434`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,748 bytes, 1,665 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3914040` | 980 | main | `rayon 1.10.0 IterProducer<Bucket<User, V>>::fold_with, filter_map leaf of the perp row scan` |
| `0x3ec09f0` | 768 | main | `rayon 1.10.0 bridge_producer_consumer::helper, IndexMap filter_map scan into 32-byte (address, amount) rows` |

Builds: `main` is `harness/Cargo.toml`, 10 units.

rayon 1.10.0 (rayon-core 1.12.1) code for `IndexMap::par_iter().filter_map(..).collect::<Vec<_>>()` of indexmap 2.7.1, in two scans over all users.

Observed in the node code:

- **0x3914040**, `IterProducer<Bucket<User, V>>::fold_with`: buckets of 0x98 bytes (value at +0, 20-byte key at +0x80). The closure object holds five references: a tree set of addresses, a flag byte, a 12-byte value, and two references that are handed on. A user is read if the flag is set or the set contains the address. The reader 0x4205370 gets the value, a copy of the 12-byte value, a copy of the address, a reference to the value at +0x48 and the two references. Its 0x50-byte result has the "none" tag 2 at +0x20 and starts with a vector of 72-byte elements. (address, result) rows of 0x68 bytes go into the vector.
- The address is read again from the bucket after the call and is copied to a stack slot before `RawVec::grow_one`. The compiler does that only when the bucket is not known to be unchanged, so the value type has interior mutability. The harness models this with an `AtomicU64`; which kind of cell the node uses, and where, is not known. Without it the function has 948 bytes instead of 980.
- **0x3ec09f0**, `bridge_producer_consumer::helper`: buckets of 0x70 bytes (key at +0x58). For each user it calls the row closure 0x38daf80 with the address and the value and collects 32-byte rows (address, u64).
- In 0x3914040 the two landing pads call two copies of the same vector drop (0x36da130 and 0x38f4f10). The build also has two copies there, from two codegen units; the symbols differ only in the `.llvm.` suffix, therefore one binding lists both addresses.

Not part of the packet: 0x38daf80. The closure in `scans.rs` has its meaning (skip excluded users; staked amount for the native token, else the balance of the token; subtract a floor; skip zero and the all-ones address), but its body does not match yet. 0x4205370 is a stand-in.

Build devices: 10 codegen units; two small functions in the lower crate `ledger` that push rows, so that `RawVec::grow_one` is an instance of that crate. The names of types and fields are descriptive, the type arguments are examples with the observed sizes and offsets.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 8 equal body; 4 different body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `genesis_user_scans::scans::holders::{closure#1}` | `0x38daf80` | nothing | different body: 629 bytes built, 646 in the node |
| `genesis_user_scans::reader::perp_row` | `0x4205370` | nothing | different body: 127 bytes built, 2670 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bbe20` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h6 (RE-002-node115-wave20-clone-growth-link) | different body: 43 bytes built, 100 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bc210` | alloc (1.95.0) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h8204dc5a4109f7d (RE-002-node115-rawvec-layout-link) | different body: 43 bytes built, 100 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rayon/src/slice/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-parallel-user-scans/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-parallel-user-scans/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
