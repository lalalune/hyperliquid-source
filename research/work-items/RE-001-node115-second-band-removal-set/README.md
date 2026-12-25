# JSON reader of the set of pending agent removals, second copy

- Component: foundation; dependencies: vendored-crates. Issues: #11389 #3914.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `17e95c4237`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,810 bytes, 1,613 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3fce690` | 1,810 | main | `serde_json deserialize_seq over StrRead for BTreeSet<(Address, Time)> (pending agent removals), second copy` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: 0x3fce690 is `deserialize_seq` of `serde_json`'s string deserializer with the visitor of an ordered set inlined. Its one caller is 0x3f71750, a `next_element_seed`. Each element is an array of two values that 0x3fd1e90 and 0x3fd2100 read as strings; both are inserted as one key into a B-tree with 0x3900d60. A missing value gives `invalid length` 0x45a8f80. The panic locations are `serde_json/src/read.rs:570:9` and `de.rs:1750:17`.
The first copy 0x1e3c060 (1,730 bytes, RE-001-node115-p05-pending-removals-set) has the same calls and locations. The second copy is 80 bytes longer: the drop of a `serde_json` error is inlined down to the drop of its `io::Error` 0x3f38b20, which the readers from 0x3ee0000 to 0x4130000 share.
Inferred: the type `BTreeSet<(Address, Time)>` and its use for pending agent removals, taken over from the packet of the first copy.
Harness: crates `u` and `l` hold the record types of RE-008-fam-a-order-decoders with the exchange records (this project). Crate `r` instantiates five readers, and `b` is a small driver, so that the readers are compiled as a library.
Build devices: 2 codegen units for crate `r`; four other readers (`ActionDelayer`, `PriorityTracker`, two more sets) that are not compared; and two functions that drop an `io::Error` in the unit of the deserializer, as in RE-006-i3915-book-json-second-band. They say nothing about the units or the calls of the node.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the callers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 13 equal body; 2 different body; 1 static or table; 1 same length; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `serde_json::de::Deserializer<R>::peek_error` | `0x3ef1a90` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_str` | `0x3fd2100` | serde_json (1.0.154) _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$ (RE-002-i3929-zforks-vendor-peer-relocations) | different body: 317 bytes built, 316 in the node |
| `<alloc::collections::btree::map::BTreeMap<K,V,A> as core::ops::drop::Drop>::drop` | `0x392ffe0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-imports-link) | same length, 14 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-second-band-removal-set/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-second-band-removal-set/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
