# Exchange: lending health of a user before and after an operation (0x2a8a360, 0x2a8a000, 0x55a22c0, 0x55a2550)

- Component: exchange; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `194fe596a4`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (2,819 bytes, 2,645 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2a8a000` | 851 | main-u16 | `Exchange lending health: enters a user whose net value is negative and fell in the set at +0xb78` |
| `0x2a8a360` | 658 | main-u16 | `Exchange lending health: copy of the user's state (+0x670) and its net value, first state layout` |
| `0x55a22c0` | 655 | main-u16 | `Exchange lending health: copy of the user's state (+0x670) and its net value, copy called by 0x55a05d0` |
| `0x55a2550` | 655 | main-u16 | `Exchange lending health: copy of the user's state (+0x670) and its net value, copy called by 0x55a03c0` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

Two steps around an operation that changes the lending state of a user; 0x2a892f0 and its copies 0x55a03c0 and 0x55a05d0 call them before and after 0x2a89500 (0x55a07e0, 0x55a12e0).

**0x2a8a360, 0x55a22c0, 0x55a2550** (observed): look the user up in the table at +0x670 (0x369a210), clone the 0x38-byte row (24 bytes at +0x20 first, then the map at +0: a ring of 40-byte pairs or a B-tree), call the summary 0x2bbc750 / 0x5494720 with the clone, state+0x6c8, state+0x90 and 0. On an error the result is 0x8000000000000001 with the error byte at +8 and the clone is dropped. Otherwise 0x4215880 turns the six words of the summary and the user into one signed number, and the result is the clone with that number at +0x38. The two later copies do not leave the result pointer in `rax`; 0x2a8a360 does.

**0x2a8a000** (observed): takes the state, a user, such a row by value and a signed limit. It computes the same number on the present row without a clone. An error is returned. If the number is below zero and below the limit and the user is not twenty times 0xbb, the user is inserted in the B-tree set at +0xb78. The row is only dropped. The return value is 0x11 for success. Its copies for the other layouts, 0x55a2050 and 0x55a1de0, are registered by RE-007-node115-exchange-mark-negative; there the insertion is a call.

What decided the match, after two partial packets (RE-007-node115-exchange-user-state-snapshot, RE-004-node115-exchange-lending-health-probe):

- The summary and the number are computed in a helper that is neither generic nor `#[inline]`. rustc then keeps the call, LLVM inlines it, the tag is tested with `cmp byte, 0; je` and its 54-byte temporary moves the other slots (frame 0x110).
- The map is a struct around the enum, both with a derived `Clone`, and the row is cloned with the derived `clone()`.
- The summary has another caller that passes a flag other than 0, or LLVM removes the argument.
- 0x2a8a360 has a caller in another codegen unit, the later copies have not.

Inferred: all names, the meaning of the set and of the row passed by value, and the types of the 24 bytes and of the map values. `State<N, C>` stands for the state layouts; `C` only separates two equal layouts, and which of the two later copies belongs to which layout follows from their callers, not from their bytes.

Build devices: `inner` and `outer` stand for the callers; two closures use the owning B-tree iterator so that its step stays a function; the bodies of 0x369a210, 0x4215880 and 0x2bbc750 are stand-ins with the right signatures.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 10 different body; 5 equal body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::BTreeMap<_, _, _> as core::clone::Clone>::clone::clone_su` | `0x2465020` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-imports-link) | different body: 982 bytes built, 971 in the node |
| `<alloc::collections::btree::map::BTreeMap<_, _, _> as core::clone::Clone>::clone::clone_su` | `0x522eeb0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 982 bytes built, 971 in the node |
| `<alloc::collections::btree::map::IntoIter<u64, base_l1::Balance>>::dying_next` | `0x2444fa0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 958 bytes built, 938 in the node |
| `<alloc::collections::btree::map::IntoIter<u64, base_l1::Balance>>::dying_next` | `0x51e06d0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 958 bytes built, 938 in the node |
| `health::health::health` | `0x2bbc750` | Lending position summary (RE-004-bole-summary-115) | different body: 196 bytes built, 2387 in the node |
| `health::health::health` | `0x5494720` | exact copy of node115-re004-bole-summary-2bbc750; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 196 bytes built, 2387 in the node |
| `<alloc::collections::vec_deque::VecDeque<(u64, base_l1::Balance)> as core::clone::Clone>::` | `0x24f1660` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-imports-link) | different body: 1375 bytes built, 1069 in the node |
| `<alloc::collections::vec_deque::VecDeque<(u64, base_l1::Balance)> as core::clone::Clone>::` | `0x5853850` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 1375 bytes built, 920 in the node |
| `base_l1::Users::get` | `0x369a210` | Per-user state lookup by address with eager LazyLock default, read as a token-ke (RE-007-i3916-risk-relocations-wave2) | different body: 36 bytes built, 434 in the node |
| `base_l1::Health::net` | `0x4215880` | assets qtys::net_balance (RE-004-node115-stream-e1-fees-book-logic-wave2-byte-ma (RE-001-node115-first-party-wave8-consolidation) | different body: 87 bytes built, 190 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-health-check/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-health-check/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
