# Address link of the deploy action: four checked addresses, three copies

- Component: assets; dependencies: none. Issues: #3908.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a2b5583a3a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,396 bytes, 3,259 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c51ab0` | 1,132 | main | `address_link::link_short::link` |
| `0x55c1110` | 1,132 | main | `address_link::link_short::link` |
| `0x55c1580` | 1,132 | main | `address_link::link_long::link` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

**What the function does** (offsets from the code; 0x2c51ab0 and 0x55c1110 are the same code for the shorter state layout, 0x55c1580 is the copy for
the longer one). `fn(out: &mut Result<(), Error>, state, request)`; the error record has 0x70 bytes, tag 0x1a2 is success. The request is a `u64`
token index at +0x00 (the callers require it to be below the number of tokens, else error 0xfa) and four 20-byte addresses a, b, c, d at +0x08, +0x1c, +0x30, +0x44.

1. Token index not 0: error 0x101. `a == b`: error 0x166.
2. `check(state, a, false)?` and `check(state, b, true)?` (0x2c57e90, 0x55cdd30 or 0x55cd8a0, pair checks that other packets compare).
3. The row of that token, row 0 of the token table (vector at +0xa8, that is `spot_meta.tokens`, stride 0x158) is unwrapped at `l1/src/spot_meta.rs:119:33`. Its optional
   address at +0x12c must exist (error 0x167) and differ from d (error 0x168).
4. The account of c in the EVM state (0x434d930; state +0x1108, long layout +0x1c78) must have no code: `code_hash.unwrap_or(KECCAK_EMPTY) == KECCAK_EMPTY`.
   c must also be absent from the index map at +0x968 (long layout +0x14d8). Otherwise error 0x169.
5. `links.entry(0)` in the ring-or-tree map at +0x398 (the key 0 is probably the same token index, an inference). Vacant: insert the 0xa0-byte record (a, b, c, d, a flag, two empty maps, a zero counter).
   Occupied: the stored d and c must equal the new ones (errors 0x168 and 0x169), then a and b are replaced.

Each copy has one caller: 0x2913750 calls 0x2c51ab0, 0x50d3f40 calls 0x55c1110 and 0x50d3530 calls 0x55c1580. RE-009-quantities-deploy-dispatch-115 describes
0x50d3f40 as a seven-way action dispatcher whose last arm this is; RE-004-quantity-name-dispatch-115 describes 0x2913750.

**Observed**: offsets, sizes, constants, error tags, order of checks, call targets. **Inferred**: all names, and the reading of step 4 as "a fresh address".

**What closed the open difference.** [RE-006-node115-orderbook-link4](../RE-006-node115-orderbook-link4/README.md) had the three functions at full length
with five differing bytes each: the node's frame is 0x20 bytes larger although no instruction touches the extra slot, and the test of the map entry's
tag has another form. Two changes in the source of step 3 give the node's code:

* `let Some(contract) = &token.contract else { return Err(..) }` in place of `token.contract.as_ref().ok_or(..)?` gives `cmp byte [tag], 0; je`.
* The comparison `d == contract` works on a copy of the token's address whose life ends before the branch. Instruction selection then forwards the copy and
  removes its stores, but the 20-byte stack object stays reserved. The 32-byte code hash of step 4 leaves a slot of the same kind.

The rest of the source is that of the earlier packet (MIT, this repository), with the error enum and the map entry model copied from it.

**Build devices**: the model is a library crate, so that public functions are called through the GOT; `#[inline(never)]` on the compared functions and on the
callees that the node calls out of line; one module per state layout; `registry_users` as a second user of the map lookup. The account lookup and the address
checks are boundaries only, their bodies are stand-ins.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 9 different body; 6 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<[u8; 20], [u64; 8]>>::get_index_of::<[u8; 20]>` | `0x2b6e200` | indexmap (2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$12get_index_of17h246 (RE-002-node115-indexmap-key-link) | different body: 123 bytes built, 176 in the node |
| `<indexmap::map::IndexMap<[u8; 20], [u64; 8]>>::get_index_of::<[u8; 20]>` | `0x4ef42f0` | indexmap (2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$12get_index_of17h246 (RE-002-node115-indexmap-key-link) | different body: 123 bytes built, 176 in the node |
| `<address_link::l1_map::VacantEntry<u64, address_link::state::Link>>::insert_entry` | `0x2424c30` | <p06entry::l1_map::VacantEntry<u64, [u64; 20: usize]>>::insert_entry (RE-001-node115-p06-l1map-insert-entry) | different body: 497 bytes built, 164 in the node |
| `<address_link::l1_map::VacantEntry<u64, address_link::state::Link>>::insert_entry` | `0x4da8390` | <p06entry::l1_map::VacantEntry<u64, [u64; 20: usize]>>::insert_entry (RE-001-i3906-foundation-relocations-wave4) | different body: 497 bytes built, 164 in the node |
| `<address_link::l1_map::L1Map<u64, address_link::state::Link>>::entry` | `0x4dc31d0` | foundation L1Map<[u64-sized key, unsigned compare], [160-byte value: nested L1Ma (RE-008-node115-l1map-entry-layouts) | different body: 758 bytes built, 953 in the node |
| `address_link::evm::account` | `0x434d930` | EVM account view: nonce, balance and code hash, None for empty code (RE-002-node115-evm-account-view-action9) | different body: 179 bytes built, 363 in the node |
| `address_link::state::check_long` | `0x55cd8a0` | Pair validation with registration table at +0x44d8 (RE-004-pair-checks-115) | different body: 129 bytes built, 1158 in the node |
| `address_link::state::check_short` | `0x2c57e90` | same compiled body as node115-re004-pair-checks-55cdd30, but 2 of 10 callee/data (RE-001-node115-exact-copy-registration) | different body: 129 bytes built, 1158 in the node |
| `address_link::state::check_short` | `0x55cdd30` | Pair validation with registration table at +0x3968 (RE-004-pair-checks-115) | different body: 129 bytes built, 1158 in the node |

Panic locations in first-party files: the node names `l1/src/spot_meta.rs:119:33`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-address-link/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-address-link/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
