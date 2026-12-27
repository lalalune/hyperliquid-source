# The genesis header of the chain specification and its state root (0x5bcd9f0, 0x5bcf8c0)

- Component: foundation, dependency `vendored-crates` (issue #11389).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Two complete functions equal the bodies that rustc 1.95.0 emits: equal length, no difference outside relocation fields, equal unwind programs and exception tables.

| Function | Bytes | Raw equal | Relocation fields | Source |
| --- | --- | --- | --- | --- |
| 0x5bcd9f0..0x5bce4c1 | 2,769 | 2,695 | 21 | `make_genesis_header` of [harness/chainspec/src/lib.rs](harness/chainspec/src/lib.rs) |
| 0x5bcf8c0..0x5bd038c | 2,764 | 2,667 | 39 | published `alloy_trie::root::state_root_ref_unhashed`, alloy-trie 0.9.5, over the genesis accounts |

`raw equal` counts equal bytes without masking. Relocation bytes are four per field.

## What the functions do

0x5bcd9f0, read from the node:

- It looks for five entries of the fork list by comparing each entry's name with a constant: `London`, `Shanghai`, `Cancun`, `Prague` and twice `Amsterdam`.
- London active at block 0 sets the base fee from the genesis, or 1,000,000,000 when the genesis has none. The other forks are tested against the genesis time.
- Shanghai sets the withdrawals root to the empty trie root. Cancun sets a zero parent beacon root and the two blob gas numbers. Prague sets the empty requests hash.
- Amsterdam sets one more hash and one more number (0) at the end of the header.
- The state root comes from a call to 0x5bcf8c0 with the genesis accounts.

0x5bcf8c0 collects the accounts with their hashed addresses into 0xb8-byte rows, sorts them by hash, encodes each account as a list of nonce, balance, storage root and
code hash, adds it to a trie builder and returns the root.

## Fields

0x5bcd9f0:

| Fields | Node address | Basis |
| --- | --- | --- |
| six fork names | 0x45a592, 0x459b98, 0x45a5b4, 0x45a5ba, 0x45a5c5 (twice) | the bytes of the constants are compared |
| three 32-byte hashes, two reads each | 0x457d80, 0x457c40, 0x458680 | the bytes of the constants are compared |
| six `memcmp` calls | GOT slot 0x64dfb50 | symbol of the node's dynamic relocation |
| +0x843 state root | 0x5bcf8c0 | the second function of this packet |
| +0xac7 `_Unwind_Resume` | 0x63f0a50 | PLT entry, by place |
| +0xacd `panic_in_cleanup` | 0x1680cab | the harness compiles an equal body |

0x5bcf8c0 (the basis of each referent is in [records.json](records.json)):

| Fields | Node address | Basis |
| --- | --- | --- |
| +0x752 `HashBuilder::add_leaf` | 0x5bcc1b0 | the harness compiles an equal body |
| fourteen calls that grow the output vector | 0x5bd35e0 | equal body |
| +0xa3b insertion sort, +0xa58 `ipnsort` | 0x5bd0980, 0x5bd0a80 | equal bodies |
| +0x9df and +0xa96 drop of the row iterator | 0x5bd5080 | equal body |
| +0xa13 and +0xaba drop of the trie builder | 0x5bd0470 | equal body |
| +0xa6d and +0xa7c drop of the row vector | 0x5bd0410, 0x5bcf080 | equal body; the node has two copies with the same bytes and the same callee, the harness has one |
| allocation errors, `panic_in_cleanup` | 0x141e264, 0x1680cab | equal bodies |
| +0x110 `Map::fold` that fills the rows | 0x5bd3ba0 | **by place**; our body has 1,294 bytes, the node's 1,507 |
| +0x31b `TrieAccount` from a genesis account | 0x144a970 | **by place**, and the registered row names it so; our body has 378 bytes, the node's 806 |
| +0x9f1 `HashBuilder::root` | 0x5bc6ba0 | **by place**, and the registered row names it so; our body has 388 bytes, the node's 340 |
| `malloc`, `sdallocx`, `memcpy`, `_Unwind_Resume` | 0x6355830, 0x635de30, GOT slot 0x64df508, 0x63f0a50 | registered jemalloc functions, dynamic symbol, PLT entry |

## What the comparison fixes

- `ChainHardforks::fork` and `get` have no `#[inline]` attribute. With the attribute 0x5bcd9f0 would be 2,814 bytes long.
- The derived list encoding of the account is that of alloy-rlp 0.3.16. With alloy-rlp and alloy-rlp-derive 0.3.17, which store the field lengths first, 77 bytes of
  0x5bcf8c0 differ: the last two fields are read through another base address. Fifteen divisions into codegen units that give the node's length all showed this difference.
  Versions before 0.3.16 were not tried.
- alloy-primitives 1.6.1 orders the hashes with `memcmp`. The other version read, 1.7.3, compares 8-byte words in its source.

## Origin of the source

This harness is adapted from published source. An earlier version of this packet called it an independent model, which was wrong.

- `make_genesis_header` and `ChainSpecBuilder::build` in [harness/chainspec/src/lib.rs](harness/chainspec/src/lib.rs) follow reth, `crates/chainspec/src/spec.rs`
  (https://github.com/paradigmxyz/reth), statement by statement. 45 of the file's 59 code lines equal lines of that file on reth main as read on 2026-12-26.
- [types.rs](harness/chainspec/src/types.rs) and [harness/genesis/src/lib.rs](harness/genesis/src/lib.rs) follow the definitions of reth-chainspec, alloy-consensus,
  alloy-genesis and alloy-hardforks (85 of 167 and 125 of 153 code lines equal). `types.rs` is largely the type file of
  [RE-002-i11388-chainspec-builder](../RE-002-i11388-chainspec-builder/README.md).
- The counts compare lines without white space, comments and attributes; very short lines are left out. The upstream files are later than the node's fork, whose exact
  revision is not established.
- reth, alloy and alloy-hardforks are licensed MIT OR Apache-2.0. The MIT texts are in [harness/](harness/LICENSE-reth-MIT). The adapted parts keep those terms.

The byte comparison does not depend on this. It does mean that the match confirms published code in the node's fork and is not an independent reconstruction.

## Limits

- `hash_x` and `word_x` stand for upstream's `block_access_list_hash` and `slot_number`. Our slot number is the constant 0; upstream main reads it from the genesis.
  Offsets, sizes and constants were checked against the node.
- 0x5bcf8c0 depends on how rustc divides the crate. The crate [state](harness/state/src/lib.rs) therefore holds, next to the one call, functions that only give the codegen
  units their sizes. They are a build device and no claim about the node. In the crate `chainspec` (16 units) the same call compiles to another body.
- Both functions are generic Ethereum code and name no type of the program, so they stay with the vendored crates. The component is foundation, like the registered builder
  functions next to them (0x5bcc6c0 to 0x5bcce70). The only direct caller of 0x5bcd9f0, 0x5bccf90, is registered as evm with the same dependency; that row is an inventory
  lead and is not changed here.

## Reproduce

From the repository root with rustc 1.95.0 and its Linux x86-64 target:

```sh
python3 -B research/work-items/RE-002-node115-genesis-header/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_genesis_header_115.py
```

`chainspec` is compiled with 16 codegen units and `state` with 5, both with ThinLTO. `verify.py` is the engine of
[RE-001-node115-vote-map-from-unique](../RE-001-node115-vote-map-from-unique/README.md), unchanged. Without options it replays the stored bodies, which keep the compiler's
empty fields. [offline.log](offline.log) is the output of the first command.
