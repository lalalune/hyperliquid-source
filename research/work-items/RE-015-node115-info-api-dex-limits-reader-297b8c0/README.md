# RE-015 #3921: perpDexLimits reader 0x297b8c0 and perpAnnotation reader 0x297bfa0 (partial)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only:
nothing from the node runs. No window is registered: the build is not equal to the node.

## Result (offline.log, run 4)

| | Node 0x297b8c0 | Built lock::dex_limits | Node 0x297bfa0 | Built lock::annotation |
| --- | ---: | ---: | ---: | ---: |
| Bytes | 653 | 653 | 1160 | 1181 |
| Instructions | 148 | 148 | 237 | 239 |
| Equal masked instructions | | 146 | | 212 |

- 0x297b8c0: same length; with the build's relocation fields masked (build.compare of RE-012-node115-dex-named-reads)
  4 fixed bytes differ, at +0x1d4, +0x1de, +0x24c and +0x258: the two lanes of one two-lane float vector are swapped
  (loads of PerpDex+0x478 and +0x488, stores movlpd/movhpd to reply +0x28 and +0x38). Not equal, so no window is registered.
- 0x297bfa0: 21 bytes longer; the differences are register and stack-slot assignment (below).

Partial: this narrows both readers, it does not match them. Relocation fields are not bound in this packet.

## Observed in the node

- Called from the profiled read closure 0x2a44610 (RE-012-node115-dex-named-reads), which passes the query String by
  reference to its stack copy (RSI), the chain pointer (RDX) and a 0x70-byte reply slot (RDI).
- Loads the String's capacity, pointer and length on entry, then calls through GOT 0x64e6a68 with (reply slot,
  chain+0x1330, pointer, length). The Ok tag of that result is the u16 0x1a2 (ActionError uses 0..=0x1a1), the DEX
  reference is at +8. On error the whole 0x70 bytes are copied to the reply as seven 16-byte moves.
- PerpDex+0x378: a word whose value i64::MIN means None (checked as cmp 0,[x]; jno). None gives the reply word
  0x8000000000000001 at +8, i.e. Ok(None) of an Option whose payload starts with an L1Map.
- PerpDex+0x4a0 points to a block whose L1Map sits at +0x30: word +0x30 equal to i64::MIN selects the B-tree (root +0x38,
  height +0x40, length +0x48); otherwise a ring (capacity +0x30, buffer +0x38, head +0x40, length +0x48) of 16-byte rows.
- The map iterator (0x48 bytes, ring variant tag 2 in the B-tree front-handle word) and the DEX reference (+0x48) go to
  0x2cfdc90, which is L1Map::from_iter for (String, u64): collect into a Vec (0x234fde0), sort when there are two or more rows
  (0x26cea50 below 21 rows, else through GOT 0x64e8070), 0x2319240 (dedup in the model), then a ring for up to 64 entries or a B-tree bulk build (0x23af300).
- After that call: PerpDex+0x480 converted u64 to f64 goes to reply +0x30; PerpDex+0x478 and +0x488 are converted as one
  two-lane vector and divided by [1e6, 1e6] (constant 0x450e80) to reply +0x28 and +0x38. The Some and None paths share
  these final stores. The query String is released last (sdallocx through GOT 0x64df4a0), also on unwind.

Observed in 0x297bfa0 (perpAnnotation; behaviour in RE-015-i3921-perp-annotation-115):

- Loads the coin String's capacity, pointer and length on entry. A coin of 101 bytes or more releases the String and
  returns error tag 0x158 with the length at reply +0x18 (cold block after the main path).
- DEX name: the coin up to its first ':' (CharSearcher::next_match 0x43cd290, out of line), else the empty name
  (pointer 1, length 0); GOT 0x64e6a68 (PerpDexs::get_by_name) with chain+0x1330. Its Ok value (+8) is the fourth
  argument of GOT 0x64e69b8 (PerpDex::parse_perp) on the whole coin, which returns the asset (u64 at +8).
- Both errors leave through one 0x70-byte stack copy, then the reply; the String is released by a tail jump.
- Store: chain+0x4638/+0x4640 is a vector of 0x200-byte rows indexed by asset / 10000; out of range builds error 0x156
  and panics through Result::unwrap (core::result::unwrap_failed, GOT 0x64df6a0); in range drops that error (0x42320d0) first.
- Row +0x1e0 is an L1Map<u64, 0x70-byte value>: ring (0x24ca3d0 binary search, 0x78-byte rows, value at +8) or B-tree
  (searched inline: keys at node+0x4d8, values 0x70 at node+0, length +0x532, edges +0x538). A hit is cloned by GOT
  0x64e6db8 (0x2f04f70) into a 0x60-byte Annotation; absent is None (0x8000000000000000).

## Harness

harness/ is the RE-012-node115-dex-named-reads harness with real reader bodies in harness/src/lock.rs (dex_limits, annotation) and
the types it reads in harness/sampler/src/lib.rs (L1Map with its iterator and FromIterator as in
src/node115-dex-registry-book-refresh, Caps, Limits, PerpDex, Dexes::perp_dex as an out-of-line stand-in for the GOT
lookup, PerpDex::coin as a stand-in for the name of an asset). build.py is an unchanged copy of that packet's verify.py,
used for its rebuild() and node reader; cases.json only names the build.

Both readers are in harness/src/lock.rs, the module that defines Lock::compute_read; that puts them in the codegen
unit of the scope closures that call them (0x2a44610, 0x2a48550), with internal linkage. Run 4 shows that this
removes the reply-pointer copy to RAX and gives the tail-jump release of the query that 0x297bfa0 has. Earlier runs had
dex_limits in model.rs, a different unit.

perpAnnotation (harness/src/lock.rs, types in harness/sampler/src/lib.rs): the coin is moved through identity, checked by
sampler::checked_coin (if len <= 100 Ok(coin) else Err(CoinTooLong(len))) with ?, then a perp_asset helper (split_once(':'),
get_by_name ?, parse_perp(coin, dex)) with ?, then annotations.get(asset / 10000).ok_or(NoAnnotationStore).unwrap() and
Ok(row.by_asset.get(&asset).map(|s| s.annotation.clone())). ActionError gained variants that own Strings (so
drop_in_place<ActionError> is a real out-of-line glue, called directly as in the node) and keeps its unwinding Drop
impl (the node's cleanup has a nested landing pad). other_colon_searches keeps CharSearcher::next_match out of line.
These shapes were found by trying them in scratch builds; only the final build (run 4) is logged.

Source shape of the built perpDexLimits reader: the query is moved into a new local (std::convert::identity)
before the lookup; the lookup result is bound to a named local and its error returned with an explicit match; the reply
is Ok(match &dex.limits { Some(l) => Some(DexLimits ..), None => None }); L1Map::iter carries no inline hint.
offline.log has three runs: the first shape (Ok(limits) from a named local, L1Map::iter with inline) at 654 B and 105
equal instructions, L1Map::iter without the hint at 650 B and 130, and the current shape at 656 B and 146.

## Remaining differences (offline.log, run 4)

- 0x297b8c0: the lane order of the two-lane conversion of PerpDex+0x478 / +0x488 (the mapping of source words to reply
  offsets is the same). Earlier runs: the RAX copy (3 bytes) and the store order; both are gone in run 4.
- 0x297bfa0: the node keeps the coin capacity in RBX for the whole function (loaded on entry with the pointer); the
  build loads the capacity after the length check and keeps it on the stack. The node puts parse_perp's result at RSP+0
  and get_by_name's at RSP+0x80; the build the other way round.

## Inferred

- Names: perpDexLimits from the closure table of RE-012-node115-dex-named-reads; the field names totalOiCap,
  oiSzCapPerPerp, maxTransferNtl and coinToOiCap are the reply fields of src/info-api (PerpDexLimitsSnapshot), matched
  here to the node offsets by the conversions only (the two USD amounts are divided by 1e6, the size is not).
- Caps keyed by a 4-byte asset index (16-byte rows); the asset to coin name mapping happens inside 0x234fde0.

## Unknown

- What fixes the lane order (0x297b8c0) and the coin register assignment (0x297bfa0).
- The real lookup functions behind GOT 0x64e6a68 / 0x64e69b8 and the real ActionError layout (the variants and
  payload offsets here are only those the two readers touch).

## Reproduce

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-015-node115-info-api-dex-limits-reader-297b8c0/harness/Cargo.toml
    python3 -B research/work-items/RE-015-node115-info-api-dex-limits-reader-297b8c0/compare.py work/dl-target

rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units, jemalloc (harness/Cargo.toml).
