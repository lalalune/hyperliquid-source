# RE-002-i3929-linked-bodies-rerun: does the "19 of 1,451" linked-body figure of #3929 still hold?

- Component ID: none (#3929 Status, "Of 1,451 first-party functions in the linked `hl-node`, 19 have the bytes of a #115 function")
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `src/hl-node` at origin/main `cc5c7fb130` (built in a checkout that added only this packet's
  first commit, which touches no source; `src/` tree `67bb30b9e098`). The first run of this packet used `662ff9571f`. The original measurement is
  [RE-002-node115-integrated-node-linked-bodies](../RE-002-node115-integrated-node-linked-bodies/README.md) at `f6cb654a5`
- Claim status: observation. The self-match control passes again with `resolve.py` (0 of 20,615 bodies lost), so the figures
  below are what the method's rules give, not lower bounds caused by unresolved addresses
- Scope included and excluded: the release and ThinLTO builds of `src/hl-node`. This packet imports `linked_bodies.py` from the
  original packet unchanged and leaves that packet's `records.json` untouched. `resolve.py` replaces its handling of code addresses
  that are not FDE starts (below). It requests no gate and no byte windows.

## Result

| First-party code in `hl-node` | Release, `f6cb654a5` | Release, `662ff9571f` | Release, now | ThinLTO, `f6cb654a5` | ThinLTO, `662ff9571f` | ThinLTO, now |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Functions | 1,451 | 2,045 | 2,639 | 1,325 | 1,876 | 2,305 |
| Bytes | 1,179,928 | 1,834,237 | 2,058,920 | 1,204,124 | 1,918,486 | 2,133,113 |
| Equal outside address operands | 19 (5,836 B) | 26 (6,919 B) | 174 (62,944 B) | 29 (7,508 B) | 44 (10,042 B) | 153 (63,649 B) |
| ... and references correspond | 4 (2,403 B) | 6 (2,677 B) | 15 (4,493 B) | 8 (2,608 B) | 9 (2,714 B) | 18 (4,530 B) |
| Registered first-party windows reached (consistent) | 4 of 12,103 | 14 of 23,121 | 31 of 23,344 | 546 of 12,103 | 529 of 23,121 | 1,104 of 23,344 |

The `662ff9571f` column was measured with the original resolution while its self-match control failed. "Now" uses `resolve.py`.

The 15 release functions whose references correspond reach 24 #115 FDEs (several occur twice in #115). Every one of them is the
start of a registered window: action-wire 15 (the `node115_alt_trading_action_deserialize` field visitors of SettleOutcomeArgs,
VoteGlobalAction, Hip3DeployAction, Hip3SchemaInput, SpotDeployAction and RegisterTemplateArgs), bridge 2
(`EthEventId` field visitor, `0x28657c0` and `0x4446a40`), foundation 3 (`unix_millis` `0x1567990`/`0x3d4f3e0`,
`duration_from_seconds` `0x15ed960`), action-dispatch 1 (`0x4200a50`), node-runtime 1 (`0x5473200`), info-api 1 (`0x21d3670`) and
constants 1 (`Chain` Display `0x1778c60`). Observations only, not corrected here:

- Our `action_dispatch::checks::keys::address` (825 B) has the bytes and references of `0x4200a50`, whose window label says
  "special_keys handler". Our gossip-config field visitor matches `0x5473200`, labelled `visit_bytes`.
- `Chain` Display `0x1778c60`: the method compares only the first 4 bytes of a `.rodata` constant, and the original packet removed
  a similar match at `0x5aabaf0` because it printed another enum's names. This one is not verified past that check.
- ThinLTO adds `LimitedWriter::write_str` `0x14cd3b0`, `bincode_fork::error::IntegerType` Debug `0x1609a40` and a 44-byte
  `RocksDbShard` Debug that equals four rust-std windows (a generic body, not first-party code).

The linked node now has 2,639 first-party functions, and 0.6% of them (15) carry #115 bytes with corresponding references. The
issue's point still holds: the byte windows describe packet builds, not the node that would be delivered.

All 347 recorded first-party placements replay on #115 (`rerun.py` with no arguments).

## The self-match control, and the fix

With the original resolution, `linked_bodies.py --self-match` on the release build loses 2,183 of 20,615 bodies (ThinLTO: 2,179 of
19,752). At `f6cb654a5` it lost 0 of 5,661. The node now links librocksdb and zstd, and `Elf.names` calls two kinds of code
address `unresolved`, which `same_reference` treats as different even in a file compared with itself:

- **inside**: 7,027 masked operands land inside another FDE, for example jumps into the middle of GCC hot and cold fragments
  (`_Z41__static_initialization_and_destruction_0v.cold` at `0xb7a5e0` in the release build).
- **fdeless**: 9 operands name `.text` code outside every FDE: libgcc `__popcountdi2` (`0x10481c0`) and zstd's hand-written
  `HUF_decompress4X1/4X2_usingDTable_internal_fast_asm_loop` (`0xdc5000`, `0xdc547d`), which are `NOTYPE` symbols with size 0.

`resolve.py` patches the imported module in place. An `inside` address becomes (host FDE, offset); two are the same when the
hosts are a surviving pair and the offsets are equal. An `fdeless` address is the same when the bytes at both addresses are equal
over the extent of our `.symtab` symbol there: its `st_size`, or for a symbol of size 0 the distance to the next symbol or FDE
start. #115 is stripped, so our symbol supplies the extent. Every other kind keeps the original rule, and the fixpoint still only
removes pairs.

Controls (`rerun.py --controls ELF`, both builds, in `offline.log`):

| Control | Release | ThinLTO |
| --- | --- | --- |
| Original resolution self-match, lost | 2,183 | 2,179 |
| `resolve.py` self-match, lost | 0 of 20,615 | 0 of 19,752 |
| Flip 1 byte of `__popcountdi2`: lost = bodies that reach it | 15 = 15 | 15 = 15 |
| Flip 1 byte of the most used `inside` host: lost = host + bodies that reach it | 3 = 3 | 3 = 3 |

The expected sets in the flip controls are computed from the operand graph, independently of the fixpoint.

Against #115 the fix changes no first-party figure: `first_party_hits` are identical with either resolution. It raises the
library and native counts (release consistent: library 4,416 to 4,896, native 3,632 to 3,827 functions; registered dependency
windows reached 9,415 to 10,090), because those bodies call into rocksdb and zstd. `offline.log` has both.

## Reproduce

```sh
export CARGO_HOME=$(mktemp -d)
CARGO_TARGET_DIR=$PWD/work/rel cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR=$PWD/work/thin cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
p=research/work-items/RE-002-i3929-linked-bodies-rerun
python3 $p/rerun.py --controls work/rel/release/hl-node                 # 0 lost; flips lose exactly their referrers
python3 $p/rerun.py --run release=work/rel/release/hl-node thin-lto=work/thin/release/hl-node
python3 $p/rerun.py                                                       # replay only; needs Python and Capstone
```

Both builds were made with rustc 1.95.0, offline and locked, in about 2 minutes each on 8 jobs. Executable digests depend on the
checkout path, so they are recorded in `offline.log` and `records.json`, not pinned. The captured node was not executed.

## Next step

Read the `.rodata` constants that `same_constant` compares by their first 4 bytes in full (string length from the referencing
instruction or the next reference), so matches like `Chain` Display can be confirmed or removed.
