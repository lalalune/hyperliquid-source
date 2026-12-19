# RE-002-i3929-linked-bodies-rerun: does the "19 of 1,451" linked-body figure of #3929 still hold?

- Component ID: none (#3929 Status, "Of 1,451 first-party functions in the linked `hl-node`, 19 have the bytes of a #115 function")
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `src/hl-node` at origin/main `cc5c7fb130` (built in a checkout that added only this packet's
  first commit, which touches no source; `src/` tree `67bb30b9e098`). The first run of this packet used `662ff9571f`. The original measurement is
  [RE-002-node115-integrated-node-linked-bodies](../RE-002-node115-integrated-node-linked-bodies/README.md) at `f6cb654a5`
- Claim status: observation. The self-match control passes again with `resolve.py` (0 of 20,615 bodies lost), so the figures
  below are what the method's rules give, not lower bounds caused by unresolved addresses. `.rodata` constants are now compared
  over their whole extent, not only their first 4 bytes
- Scope included and excluded: the release and ThinLTO builds of `src/hl-node`. This packet imports `linked_bodies.py` from the
  original packet unchanged and leaves that packet's `records.json` untouched. `resolve.py` replaces its handling of code addresses
  that are not FDE starts and adds a full-extent `.rodata` constant check (below). It requests no gate and no byte windows.

## Result

| First-party code in `hl-node` | Release, `f6cb654a5` | Release, `662ff9571f` | Release, now | ThinLTO, `f6cb654a5` | ThinLTO, `662ff9571f` | ThinLTO, now |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Functions | 1,451 | 2,045 | 2,639 | 1,325 | 1,876 | 2,305 |
| Bytes | 1,179,928 | 1,834,237 | 2,058,920 | 1,204,124 | 1,918,486 | 2,133,113 |
| Equal outside address operands | 19 (5,836 B) | 26 (6,919 B) | 174 (62,944 B) | 29 (7,508 B) | 44 (10,042 B) | 153 (63,649 B) |
| ... and references correspond | 4 (2,403 B) | 6 (2,677 B) | 15 (4,493 B) | 8 (2,608 B) | 9 (2,714 B) | 17 (4,486 B) |
| Registered first-party windows reached (consistent) | 4 of 12,103 | 14 of 23,121 | 31 of 23,379 | 546 of 12,103 | 529 of 23,121 | 413 of 23,379 |

The `662ff9571f` column was measured with the original resolution while its self-match control failed. "Now" uses `resolve.py`
with full constants, against the registry at `400efa4399`.

The 15 release functions whose references correspond reach 24 #115 FDEs (several occur twice in #115). Every one of them is the
start of a registered window: action-wire 15 (the `node115_alt_trading_action_deserialize` field visitors of SettleOutcomeArgs,
VoteGlobalAction, Hip3DeployAction, Hip3SchemaInput, SpotDeployAction and RegisterTemplateArgs), bridge 2
(`EthEventId` field visitor, `0x28657c0` and `0x4446a40`), foundation 3 (`unix_millis` `0x1567990`/`0x3d4f3e0`,
`duration_from_seconds` `0x15ed960`), action-dispatch 1 (`0x4200a50`), node-runtime 1 (`0x5473200`), info-api 1 (`0x21d3670`) and
constants 1 (`Chain` Display `0x1778c60`). Observations only, not corrected here:

- Our `action_dispatch::checks::keys::address` (825 B) has the bytes and references of `0x4200a50`, whose window label says
  "special_keys handler". Our gossip-config field visitor matches `0x5473200`, labelled `visit_bytes`.
- `Chain` Display `0x1778c60` is confirmed past the 4-byte check. The original packet removed a similar match at `0x5aabaf0`
  because it printed another enum's names. Here both files jump through a table indexed by the tag byte. They pass
  `(ptr, len)` = `Local`/5, `Sandbox`/7, `Testnet`/7, `Mainnet`/7. The strings are laid out identically, at
  `0x482133 +0/+5/+0xc/+0x13` in #115 and `0x270950` plus the same offsets in ours.
- ThinLTO adds `LimitedWriter::write_str` `0x14cd3b0` and `bincode_fork::error::IntegerType` Debug `0x1609a40`. Its 44-byte
  `RocksDbShard` Debug matched four rust-std windows by the 4-byte rule. The full constant check removes it, so 18 becomes 17.

The linked node now has 2,639 first-party functions, and 0.6% of them (15) carry #115 bytes with corresponding references. The
issue's point still holds: the byte windows describe packet builds, not the node that would be delivered.

All 344 recorded first-party placements replay on #115 (`rerun.py` with no arguments).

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
windows reached 9,415 to 10,090), because those bodies call into rocksdb and zstd. Both runs used the 4-byte constant rule and
the registry at `cc5c7fb130`. `offline.log` has both.

## Full-extent constants

`linked_bodies.same_constant` accepts a `.rodata` operand when its first 4 bytes agree. With `constants='full'` (the default in
`rerun.py`), `resolve.py` also requires the bytes to agree from the address to the next `.rodata` address our file references. That
is any RIP-relative operand of an FDE body or a RELATIVE relocation, giving 13,342 boundaries in the release build. The
comparison covers at least 4 and at most 4,096 bytes. Jump tables keep the original offset rule. This rule only adds a
condition, so it can only remove pairs.

| Same builds, same registry | Prefix (4 bytes) | Full extent |
| --- | ---: | ---: |
| Release first-party consistent | 15 | 15 |
| Release library + native consistent | 8,723 | 8,716 |
| Release registered dependency windows reached | 10,091 | 10,081 |
| ThinLTO first-party consistent | 18 | 17 |
| ThinLTO library + native consistent | 9,265 | 9,201 |
| ThinLTO registered first-party windows reached | 1,104 | 413 |

The ThinLTO drop from 1,104 to 413 windows comes mainly from 55 small library bodies. Each one paired with many #115 windows
whose string constants share only their first 4 bytes.

Control (`rerun.py --controls`): one byte is flipped at offset 4 of the `.rodata` string `0xff383` (`basic_st...`, 297 direct
referrers in the release build). With full constants, self-match then loses exactly those referrers plus everything that reaches
them: 1,344 = 1,344. With the 4-byte rule it loses 0.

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

References into `.data.rel.ro`, `.data`, `.bss` and other non-`.rodata` data (vtables, panic `Location` records, statics) still
compare only the section name. Compare them through their relocations: each RELATIVE slot must name a corresponding function
pair or an equal constant. This is needed before any of these pairs can count as full-body equality rather than equality of
code and constants.
