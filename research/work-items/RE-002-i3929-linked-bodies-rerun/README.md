# RE-002-i3929-linked-bodies-rerun: does the "19 of 1,451" linked-body figure of #3929 still hold?

- Component ID: none (#3929 Status, "Of 1,451 first-party functions in the linked `hl-node`, 19 have the bytes of a #115 function")
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: see "Current figures". Every section after it was measured on
  `src/hl-node` at origin/main `a0165e0944`; the runs before that used `5de5e7f0fb` (`src/` tree `ecde6d0762`), `cc5c7fb130` (tree `67bb30b9e098`) and `662ff9571f`.
  The original measurement is
  [RE-002-node115-integrated-node-linked-bodies](../RE-002-node115-integrated-node-linked-bodies/README.md) at `f6cb654a5`
- Claim status: observation. The self-match control passes again with `resolve.py` (0 of 20,615 bodies lost), so the figures
  below are what the method's rules give, not lower bounds caused by unresolved addresses. `.rodata` constants are now compared
  over their whole extent, not only their first 4 bytes (a constant shorter than 4 bytes over its own length when both files
  reference its end, and a literal followed by zero padding in ours up to where #115 references the next address), and references into `.data.rel.ro` and `.data` are compared through their relocation slots, not only by
  section name
- Scope included and excluded: the release and ThinLTO builds of `src/hl-node`. This packet imports `linked_bodies.py` from the
  original packet unchanged and leaves that packet's `records.json` untouched. `resolve.py` replaces its handling of code addresses
  that are not FDE starts and adds a full-extent `.rodata` constant check and a relocation-aware data check (below). It requests
  no gate and no byte windows.

## Current figures (round 7)

`records.json` holds these three runs. The registry has 25,632 to 25,657 first-party windows (the checkout was rebased between the first run and the other two).

| First-party code in `hl-node` | Release, no LTO | ThinLTO | ThinLTO with jemalloc |
| --- | ---: | ---: | ---: |
| Source | `ee091d3d1b` | `6f79356643` | `c7da829c53` + [jemalloc](../RE-002-i3929-hl-node-jemalloc/README.md) |
| Functions | 3,999 | 3,674 | 3,669 |
| Bytes | 3,831,632 | 4,052,783 | 4,157,578 |
| Equal outside address operands | 194 (75,141 B) | 176 (76,747 B) | 398 (201,017 B) |
| ... and references correspond | 16 (6,739 B) | 26 (8,174 B) | 25 (7,563 B) |
| Registered first-party windows reached (consistent) | 37 | 439 | 439 |

- main's release profile is ThinLTO with `strip = "symbols"` since `91ac97b963`, so the last column is the node as it would be delivered.
  The measurement needs symbols: build with `CARGO_PROFILE_RELEASE_STRIP=none`. The first build also added the `zmij` lock edge that
  `38046214e1` later put on main, because `ee091d3d1b` does not build with `--locked`.
- At `a0165e0944` the first two columns had 15 (4,493 B) and 18 (4,682 B) (next section).
- All 838 recorded first-party placements replay on #115.
- "First-party" is decided by symbol name. In a ThinLTO build the `expecting` functions of our visitors are named `<T as Expected>::fmt`
  and count as library code, so the ThinLTO columns are undercounted.

### Constants behind a `.got` slot

Until round 6 a `.got` slot was treated as its destination, and a constant behind one was not compared. `resolve.py` (`got='compare'`, the
default) now treats the slot as part of the reference: a slot and a direct operand never correspond, and a `.rodata` constant behind a slot
is compared under the same extent rule as a direct one. `--ignore-got` keeps the old rule. On the `ee091d3d1b` release and ThinLTO
builds, both rules give the same figures in every group (first-party, library, native, windows), so no figure of this packet
depended on the gap.

Controls (`rerun.py --controls`, `ee091d3d1b` release build; 140 operands reach 19 `.rodata` constants and 58 reach 14 objects
through a slot). Lost and expected agree in every row, and all earlier controls pass on this build too:

| Change in the target copy | `.got` compared | `.got` ignored |
| --- | ---: | ---: |
| Flip a byte of `.rodata` `0x2ed100`, reached only behind a slot | 1,544 = 1,544 | 0 |
| Operand `0x4da694` names `.rodata` `0x2e5ed0` instead of its slot | 16 = 16 | 0 |
| Operand `0x4eb42e` names object `0x14d4bb8` instead of its slot | 8 = 8 | 0 |

## Result at `a0165e0944` (round 6)

| First-party code in `hl-node` | Release, `f6cb654a5` | Release, `662ff9571f` | Release, now | ThinLTO, `f6cb654a5` | ThinLTO, `662ff9571f` | ThinLTO, now |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Functions | 1,451 | 2,045 | 2,717 | 1,325 | 1,876 | 2,384 |
| Bytes | 1,179,928 | 1,834,237 | 2,098,044 | 1,204,124 | 1,918,486 | 2,179,727 |
| Equal outside address operands | 19 (5,836 B) | 26 (6,919 B) | 175 (63,014 B) | 29 (7,508 B) | 44 (10,042 B) | 154 (63,719 B) |
| ... and references correspond | 4 (2,403 B) | 6 (2,677 B) | 15 (4,493 B) | 8 (2,608 B) | 9 (2,714 B) | 18 (4,682 B) |
| Registered first-party windows reached (consistent) | 4 of 12,103 | 14 of 23,121 | 32 of 23,458 | 546 of 12,103 | 529 of 23,121 | 427 of 23,458 |

The `662ff9571f` column was measured with the original resolution while its self-match control failed. "Now" uses `resolve.py`
with full constants (short and padded constants included, below) and relocation-aware data, on the same `a0165e0944` builds,
against the registry at `7cb16a3b8c` (23,458 first-party windows; round 5 used `a0165e0944`, 23,454). Earlier
"now" figures: round 5 (no padding exception): release 15 (4,493 B), ThinLTO 17 (4,562 B); `5de5e7f0fb`, 4-byte floor: release 15 (4,493 B), ThinLTO 16 (4,268 B); `cc5c7fb130`, section-only data: release
15, ThinLTO 17 (4,486 B). The ThinLTO drop from 17 to 16 was not a source change; it is traced under "Short constants".

The 15 release functions whose references correspond reach 25 #115 FDEs (several occur twice in #115; the `Hip3DeployAction`
field visitor now reaches its second copy `0x3b55420` too). Every one of them is the
start of a registered window: action-wire 16 (the `node115_alt_trading_action_deserialize` field visitors of SettleOutcomeArgs,
VoteGlobalAction, Hip3DeployAction, Hip3SchemaInput, SpotDeployAction and RegisterTemplateArgs), bridge 2
(`EthEventId` field visitor, `0x28657c0` and `0x4446a40`), foundation 3 (`unix_millis` `0x1567990`/`0x3d4f3e0`,
`duration_from_seconds` `0x15ed960`), action-dispatch 1 (`0x4200a50`), node-runtime 1 (`0x5473200`), info-api 1 (`0x21d3670`) and
constants 1 (`Chain` Display `0x1778c60`). Observations only, not corrected here:

- Our `action_dispatch::checks::keys::address` (825 B) has the bytes and references of `0x4200a50`, whose window label says
  "special_keys handler". Our gossip-config field visitor matches `0x5473200`, labelled `visit_bytes`.
- `Chain` Display `0x1778c60` is confirmed past the 4-byte check. The original packet removed a similar match at `0x5aabaf0`
  because it printed another enum's names. Here both files jump through a table indexed by the tag byte. They pass
  `(ptr, len)` = `Local`/5, `Sandbox`/7, `Testnet`/7, `Mainnet`/7. The strings are laid out identically, at
  `0x482133 +0/+5/+0xc/+0x13` in #115 and `0x270950` plus the same offsets in our `cc5c7fb130` release build.
- ThinLTO adds `LimitedWriter::write_str` `0x14cd3b0` and `bincode_fork::error::IntegerType` Debug `0x1609a40`. Both of our
  `IntegerType` Debug copies in the `5de5e7f0fb` build (one in the `a0165e0944` build) reference a 104-byte `.data.rel.ro` table (ours `0x10651f0` and `0x10697d8`, #115 `0x6403308`) of 13
  RELATIVE pointers to the variant names (`U8`, `U16`, ... at #115 `0x46a9fb`). The data check compares all 13 strings and
  passes. Its 44-byte
  `RocksDbShard` Debug matched four rust-std windows by the 4-byte rule. The full constant check removes it, so 18 becomes 17.
- At `a0165e0944` ThinLTO also has `LimitedDisplay<T>` Display `0x16e4190` (120 B). It calls through a 48-byte `LimitedWriter`
  `fmt::Write` vtable (ours `0x106ad88`, #115 `0x640afa8`) whose slots name `write_str` `0x14cd3b0` and two library bodies
  (`0x16d9690`, `0x16d97d0`); it is one of the pairs the short-constant rule keeps through a callee or object, not directly.
  Our second copy `0x9672a0` (vtable `0x1074fd0`) was unpaired until round 6: its 5-byte `"[...]"` (`0x116d5e`) is followed by
  5 zero bytes up to our next referenced address, and #115 `0x47d194` by 3 zero bytes and then its next referenced address
  `0x47d19c`. The padding exception (below) compares the 8 bytes `"[...]\0\0\0"` and pairs it with `0x16e4190` and five other
  #115 bodies, so ThinLTO first-party is 18 (4,682 B).

The linked node now has 2,717 first-party functions, and 0.6% of them (15) carry #115 bytes with corresponding references. In the
release build, none of these 15 references `.data`, `.data.rel.ro` or `.bss`: over their 25 placements, the 97 masked
operands name 80 `.rodata` constants, 12 imports and 5 functions (`object_stats.py`). They are therefore
equal in code, in every constant they reference and in their callees, under this method. The issue's point still holds: the byte
windows describe packet builds, not the node that would be delivered.

All 348 recorded first-party placements replay on #115 (`rerun.py` with no arguments).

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

### Short constants: the ThinLTO `Hip3DeployAction` regression

`trace_pair.py ELF SUBSTRING TARGET` prints, for one body, what each masked operand names in both files and why a pair
fails. On the `cc5c7fb130` ThinLTO build our field visitor `0x664b00` (218 B) pairs with `0x21d5180`. On the `a0165e0944` build
`0x671fa0` has the same masked bytes and fails at one operand, `+0x37`: the field name `"dex"` (ours `0x100614`, #115
`0x5e5560`). No source change is involved:

- The visitor's source, `src/node115-alt-trading-action-deserialize/src/deploy.rs`, is unchanged between `cc5c7fb130` and
  `5de5e7f0fb`; that crate changed only in `bytes.rs` and `decode.rs` (`70aab5258d`, `9f2f97903f`: hex and decimal decoding).
  `df04e8870d` (#3912, `AssetWire`), suggested as the cause, is an ancestor of both commits.
- `"dex"` is 3 bytes. Both of our builds reference the address 3 bytes later, and so does #115 (`0x5e5563`). The code compares only
  3 bytes there: `lea rax,[rdx-3]; ror rax,1; cmp rax,6` picks a jump-table case by length, and the `len == 3` case loads
  `"dex"` into `rsi` and calls `bcmp` with `rdx = len` (`0x21d518a`..`0x21d51c1` in #115, the same masked bytes in ours).
- The 4-byte floor (`linked_bodies.same_constant`, kept by the full rule) also compares the first byte of the next literal. In
  #115 that is `"includeDebugDetails"` (`i`). In the `cc5c7fb130` build it was `"id"` (`i`, an accidental match); in the
  `a0165e0944` build it is `"token"` (`t`). The string pool order changed, the visitor did not.

So `resolve.py` (constants `full`, the default) now compares a short constant over its own length n < 4 when the next `.rodata`
address our file references is n bytes on and #115 also references the address n bytes after its operand. Otherwise the 4-byte
floor stays. `--floor4-constants` (constants `full4`) keeps the previous rule. The #115 reference set (52,312 addresses, all
FDE bodies decoded) takes about 2 minutes to build and is cached per file. This exception is the only place where the rule is
looser than the original 4-byte rule, and the boundary condition in both files is what bounds the literal; a reference into
the middle of a longer constant would also end the extent there, so a short extent is weaker evidence than a full one.

Effect on the `a0165e0944` builds, same registry (`short_gained.py` and `offline.log`):

| `a0165e0944` builds | 4-byte floor | Short constants |
| --- | ---: | ---: |
| Release first-party consistent | 15 (4,493 B) | 15 (4,493 B) |
| Release library + native consistent | 7,975 | 8,920 |
| Release registered dependency windows reached | 9,160 | 10,109 |
| ThinLTO first-party consistent | 15 (4,224 B) | 17 (4,562 B) |
| ThinLTO library + native consistent | 8,480 | 9,555 |
| ThinLTO registered dependency windows reached | 9,897 | 11,130 |
| Registered first-party windows reached, release / ThinLTO | 31 / 412 | 32 / 419 |

In the release build the rule keeps 2,205 more (ours, #115) pairs (949 of our bodies) and removes none. 452 of them differ
directly at a short constant: 387 at a 1-byte constant (for example the C++ empty string, a NUL followed by `" is no"` in ours
and `"/home/"` in #115), 64 at the 2-byte `"()"` and 1 at `"dex"` (the release visitor now also pairs with the second #115 copy
`0x3b55420`). The other 1,753 follow through a callee, an object or an object slot. ThinLTO first-party gains the
`Hip3DeployAction` visitor (`0x21d5180`, `0x3b55420`) and `LimitedDisplay<T>` Display `0x16e4190`. Under the 4-byte floor
ThinLTO went from 16 (`5de5e7f0fb`) to 15 (`a0165e0944`) without losing a match: the `5de5e7f0fb` build had two paired copies of
the 44-byte `IntegerType` Debug (both `0x1609a40`), the `a0165e0944` build has one.

Control (`rerun.py --controls`): flip the byte right after the 1-byte constant `0xfc97a` (595 direct referrers), which is the
first byte of the next constant `0xfc97b`. With short constants self-match loses exactly that constant's dependants (25 = 25);
with the 4-byte floor it also loses the 1-byte constant's dependants (9,461 = 9,461). The other controls, rerun on the
`a0165e0944` release build: original resolution loses 2,183; `resolve.py` self-match loses 0 of 20,811; the `fdeless` flip
(`0x1071220`) 217 = 217; the `inside` flip (`0xb953c0`) 3 = 3; byte 4 of `0x103a5e` 2,305 = 2,305 (prefix rule 0); the object
byte flip and the slot redirect of vtable `0x1074df8` 483 = 483 each (section-only data 0).

### Padding: a literal bounded by #115's own next reference

The full rule takes the extent of a constant from our file only. A literal that is followed in ours by alignment padding up to
the next referenced address is then compared with whatever #115 placed after its copy. `resolve.py` (constants `full`, the
default) therefore also reads #115's next referenced `.rodata` address, m bytes after its operand. When 4 <= m < n (our
extent), our bytes before m are not all zero and our bytes from m to n are all zero, only the m bytes are compared. Both files
have to bound the literal: ours by zeros, #115 by a reference. `--no-pad-constants` (constants `short`) keeps the round-5 rule.

Controls (`rerun.py --controls`, and `padding_control` alone on both builds, `offline.log`). A self-match cannot reach the
exception, because both files reference the same addresses. The control therefore flips the last padding byte of a referenced
ASCII literal in the target copy and adds one address to the target's reference set (the code is unchanged, so every other
address is the file's own):

| Literal (direct referrers) | Boundary added to the target | `full` lost / expected | `short` lost / expected |
| --- | --- | ---: | ---: |
| release `0x135ad8` `"basic_string: construction from null is not valid"` + 7 zero bytes (99) | none | 2,383 / 2,383 | 2,383 / 2,383 |
| | `0x135b0f`, the flipped padding byte | 0 / 0 | 2,383 / 2,383 |
| | `0x135b08`, the literal's last byte (a nonzero byte follows) | 2,383 / 2,383 | |
| ThinLTO `0xed6ed` `"size overflow"` + 6 zero bytes (139) | none | 309 / 309 | 309 / 309 |
| | `0xed6ff`, the flipped padding byte | 0 / 0 | 309 / 309 |
| | `0xed6f9`, the literal's last byte | 309 / 309 | |

The expected sets are the literal's dependants in the reference graph, computed independently of the fixpoint.

Effect, same `a0165e0944` builds and the same registry (`7cb16a3b8c`), `pad_gained.py` and `offline.log`:

| `a0165e0944` builds | Round-5 rule (`short`) | Padding exception (`full`) |
| --- | ---: | ---: |
| Release first-party consistent | 15 (4,493 B) | 15 (4,493 B) |
| Release library + native consistent | 8,920 | 8,927 |
| Release registered dependency windows reached | 10,109 | 10,115 |
| ThinLTO first-party consistent | 17 (4,562 B) | 18 (4,682 B) |
| ThinLTO library + native consistent | 9,555 | 9,563 |
| ThinLTO registered dependency windows reached | 11,130 | 11,140 |
| Registered first-party windows reached, release / ThinLTO | 32 / 419 | 32 / 427 |

The exception keeps 63 more (ours, #115) pairs in the release build (7 of our bodies) and 152 in ThinLTO (14 bodies), and
removes none. 62 and 149 of them differ directly at a padded constant (35 and 92 distinct constant pairs), for example
`"description() is deprecated; use Display"` (ours `0x28a7f9`, 40 bytes and 7 zero bytes; #115 `0x47cd37` and four other
copies, each followed directly by the next literal), `"LayoutError"` and `"[...]"` in ThinLTO. The first-party gain is the
second `LimitedDisplay<T>` Display copy above.

The exception is weaker where the zeros in ours are data, not padding. The release gains include two lookup tables (ours
`0x151a40`, 64 bytes of which the last 32 are zero, #115 `0x9809a0` referenced again at +32; ours `0x153f00`, 48 bytes with 12
trailing zeros). The comparison then covers only the part before #115's next reference. The bodies that gain through them are
library or native code (release first-party stays 15).

## Data references through relocations

`linked_bodies.py` compares a reference into `.data.rel.ro` or `.data` only by section name. With `data='relocs'` (the default in
`rerun.py`; `--section-data` keeps the old rule), `resolve.py` names such an address `('object', elf, va)`, also when code reaches
it through a `.got` slot. Two objects correspond when, over the extent of ours:

- the relocation slots (`.rela.dyn`, `.rela.plt`) start at the same offsets and have the same types;
- the bytes outside the slots are equal;
- each symbolic slot names the same symbol with the same addend, and each RELATIVE slot names a corresponding destination:
  a surviving function pair, the same `inside`/`fdeless` code, an equal `.rodata` constant (full extent, or 4 bytes with
  `--prefix-constants`), or again a corresponding object.

The extent runs from the address to the next `.data`/`.data.rel.ro` address that our file references (masked operand or
RELATIVE addend) or names by a `.symtab` symbol, at most 4,096 bytes. `#115` is stripped, so our file supplies it. A comparison
under way further up is assumed to correspond (greatest fixpoint); a failed object pair stays failed for the rest of that match,
because pairs only shrink. `.bss` has no contents and keeps the section rule. Like the other rules this one only removes pairs.

Controls (`rerun.py --controls`, release, `offline.log`). The expected sets are computed from a reference graph that now also has
edges from code to objects and from objects to the destinations of their slots:

| Control | Lost | Expected |
| --- | ---: | ---: |
| Self-match, relocation-aware data | 0 of 20,757 | 0 |
| Flip byte 0 of object `0x1069e40` (a Rust vtable, `anon...86`), relocation-aware | 484 | 484 |
| The same flip, section-only data | 0 | 0 |
| Redirect its slot `0x1069e58` from `0xfa0670` to `0xfa0690` (a body of another length), relocation-aware | 484 | 484 |
| The same redirect, section-only data | 0 | 0 |
| Earlier controls (`fdeless` flip, `inside` flip, `.rodata` byte 4) | 217, 3, 2,305 | 217, 3, 2,305 |

The earlier controls expect more bodies than in the previous run (for example 15 to 217 for the `fdeless` flip) because loss
now also travels through vtables and other objects that point at the changed code.

Effect on the same builds and registry:

| `5de5e7f0fb` builds | Section-only data | Relocation-aware data |
| --- | ---: | ---: |
| Release first-party consistent | 15 (4,493 B) | 15 (4,493 B) |
| Release library + native consistent | 8,720 | 7,973 |
| Release registered dependency windows reached | 10,084 | 9,160 |
| ThinLTO first-party consistent | 16 (4,268 B) | 16 (4,268 B) |
| ThinLTO library + native consistent | 9,210 | 8,476 |
| ThinLTO registered dependency windows reached | 10,807 | 9,899 |
| Registered first-party windows reached, release / ThinLTO | 31 / 412 | 31 / 412 |

In the release build the rule removes 23,703 candidate (ours, #115) pairs; most of them are alternative candidates of generic
library bodies. By the first object reference that fails (`why_removed.py`, output in `offline.log`): 18,307 a slot points
at a different `.rodata` constant (for example C++ `std::function` type-name strings of rocksdb lambdas), 2,123 a slot's function
is not a surviving pair, 1,197 the slot offsets differ, 868 a nested object's constant differs, 704 the bytes outside the slots
differ (for example a Rust vtable whose size field is `0x18` in ours, `0x1066030`, and `0x10` in #115 `0x64c7128`), 132 a
symbolic slot differs (`__class_type_info` against `__pointer_type_info`), and 372 lose a callee or another reference instead.

After the rule, the release pairs that survive (`object_stats.py`) name 356 distinct object pairs (14,968 B of our extents) through 9,693 operands; the
objects hold 981 function, 257 symbolic, 233 `.rodata` and 116 object slots. Still compared by section only: 30,751 `.bss`
operands of surviving release pairs (all library or native code), and `.rodata` or data reached through a `.got` slot of a
code operand whose destination is not an object. On the `a0165e0944` release build with short constants: 451 object pairs
(29,688 B) through 11,236 operands, holding 2,617 function, 308 symbolic, 228 `.rodata` and 188 object slots, and 36,331 `.bss`
operands still compared by section.

## `.bss` references: consistency across the surviving pairs

`.bss` has no contents, so no pair can be checked against it on its own. `bss_consistency.py` instead checks, over all pairs
that survive on the `a0165e0944` builds (full constants with short constants, relocation-aware data), whether the
`.bss` addresses they meet admit a one-to-one correspondence of statics. A `.got` slot that holds a `.bss` address counts as
that address. The script removes no pair; it reports what a rule built on these checks would have to remove. Output is in
`offline.log`.

| `a0165e0944` builds | Release | ThinLTO |
| --- | ---: | ---: |
| `.bss` operand placements in surviving pairs (native / library / first-party) | 35,898 / 433 / 0 | 35,980 / 458 / 0 |
| Our `.bss` addresses met / #115 `.bss` addresses met | 2,153 / 2,153 | 2,198 / 2,198 |
| Connected groups (our address joined to every #115 address it meets) | 1,023 | 1,068 |
| ... of one address on each side | 781 | 826 |
| ... of k > 1 on each side, every one of ours meeting all k of #115 | 242 (1,372 addresses) | 242 (1,372 addresses) |
| Groups with unequal sides, or incomplete | 0 | 0 |
| Our sized `.bss` `OBJECT` symbols reached at two or more offsets / with differing #115 offsets | 83 / 0 | 86 / 0 |

The groups with k > 1 are per-translation-unit copies of C++ header statics in rocksdb. For example, `rocksdb::empty_operand_list`
has 131 copies in our file (`0x10b19b0`, `0x10b1f00`, ...). 95 of them are met at `+0` and at `+0x10`, making two groups of
95 on each side, from static initialisers such as `_GLOBAL__sub_I_convenience.cc` (`0x8701c0`). `rocksdb::global_op_stage_table`
gives groups of 14. One group of 28 addresses has no sized symbol. Initialisers that are identical except for which copy they
touch pair with every copy. Each group is therefore complete bipartite with equal sides, and any one-to-one choice inside it
is consistent. Within every
static reached at several offsets, the #115 addresses keep our differences.

What this shows: a rule that requires one consistent one-to-one map of `.bss` statics and preserved offsets inside each
static would remove no surviving pair in either build, so the figures above stand with `.bss` included at that strength.
What it does not show: equal initial values or sizes (`.bss` is zero-filled, and #115 has no symbols to give a static's
size), or anything about TLS (`.tbss`), which code reaches through `%fs`, not through a masked operand. The 15 release first-party
bodies reference no `.bss` either way.

## Reproduce

```sh
export CARGO_HOME=$(mktemp -d)
export CARGO_PROFILE_RELEASE_STRIP=none
CARGO_PROFILE_RELEASE_LTO=false CARGO_TARGET_DIR=$PWD/work/rel cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR=$PWD/work/thin cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
p=research/work-items/RE-002-i3929-linked-bodies-rerun
python3 $p/rerun.py --controls work/rel/release/hl-node                 # 0 lost; flips and the redirect lose exactly their dependants
python3 $p/rerun.py --run release=work/rel/release/hl-node thin-lto=work/thin/release/hl-node
python3 $p/rerun.py --ignore-got --run ...                                # a .got slot is its destination, for the comparison
python3 $p/rerun.py --section-data --run ...                              # the section-only data rule, for the comparison
python3 $p/rerun.py --floor4-constants --run ...                          # the 4-byte floor for short constants, for the comparison
python3 $p/rerun.py                                                       # replay only; needs Python and Capstone
python3 $p/trace_pair.py work/thin/release/hl-node Hip3DeployAction 0x21d5180   # why one pair holds or fails
python3 $p/short_gained.py work/rel/release/hl-node                       # pairs the short-constant rule keeps
python3 $p/pad_gained.py work/thin/release/hl-node                        # pairs the padding exception keeps
python3 $p/rerun.py --no-pad-constants --run ...                          # the round-5 rule, for the comparison
python3 $p/bss_consistency.py work/rel/release/hl-node                    # .bss map over the surviving pairs
```

Both builds were made with rustc 1.95.0, offline and locked, in about 2 minutes each on 8 jobs. Executable digests depend on the
checkout path, so they are recorded in `offline.log` and `records.json`, not pinned. The captured node was not executed.

## Next step (as of round 6, done in round 7: "Constants behind a `.got` slot")

`.bss` references are consistent across the surviving pairs, and a literal followed by padding is now bounded by #115's own
next reference (above). A pair could still be wrong in ways this method does not test: `.rodata` reached through a `.got` slot
of a non-object destination, TLS, and the initial values of zero-filled statics. The next bounded step is the `.got` case:
name a `.got` slot whose RELATIVE addend lands in `.rodata` as that constant and compare it under the same rule, with a flip
control on one such constant.

## Next step

The bodies that now fail only through a reference mostly reach `serde_json::error::make_error` or jemalloc. Two bounded steps follow:

1. A thread-pointer rule: jemalloc addresses its TLS object at -4264 in #115 and at -3856 in ours, which breaks 54 of its functions and
   every body that depends on them. `verify.py` in RE-002-i3929-hl-node-jemalloc compares those fields relative to the object; the same rule can go into `resolve.py`.
2. `core::panic::Location` paths: line and column already agree (501:25 in `make_error`), but the file name is the checkout's in ours and
   `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/error.rs` in #115. Measure a build with `--remap-path-prefix`.
