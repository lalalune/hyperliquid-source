# RE-015 #3921: perpDexLimits reader 0x297b8c0 (partial)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only:
nothing from the node runs. No window is registered: the build is not equal to the node.

## Result (offline.log)

| | Node 0x297b8c0 | Built model::dex_limits |
| --- | ---: | ---: |
| Bytes | 653 | 656 |
| Instructions | 148 | 149 |

146 of the 148 node instructions are in equal blocks of the masked listings (immediates and displacements replaced by X;
relocation fields are not bound in this packet). Partial: this narrows the reader, it does not match it.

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

## Harness

harness/ is the RE-012-node115-dex-named-reads harness with a real reader body in harness/src/model.rs (dex_limits) and
the types it reads in harness/sampler/src/lib.rs (L1Map with its iterator and FromIterator as in
src/node115-dex-registry-book-refresh, Caps, Limits, PerpDex, Dexes::perp_dex as an out-of-line stand-in for the GOT
lookup, PerpDex::coin as a stand-in for the name of an asset). build.py is an unchanged copy of that packet's verify.py,
used for its rebuild() and node reader; cases.json only names the build.

Source shape of the built reader (harness/src/model.rs): the query is moved into a new local (std::convert::identity)
before the lookup; the lookup result is bound to a named local and its error returned with an explicit match; the reply
is Ok(match &dex.limits { Some(l) => Some(DexLimits ..), None => None }); L1Map::iter carries no inline hint.
offline.log has three runs: the first shape (Ok(limits) from a named local, L1Map::iter with inline) at 654 B and 105
equal instructions, L1Map::iter without the hint at 650 B and 130, and the current shape at 656 B and 146.

## Remaining differences (offline.log, last run)

- The build copies the reply pointer to RAX before returning (mov rax,r15, 3 bytes, the whole length difference); the
  node never sets RAX in this function, and its callers in 0x2a44610 do not read it. In this harness the reader is
  called from another codegen unit and keeps its global symbol; with one codegen unit for the whole harness the copy
  disappears but the final release of the query becomes a tail jump, which the node does not have (scratch builds, not
  logged). The sibling reader 0x297ae90 (RE-012-info-open-query-115) has the node's epilogue too.
- Order of the three float stores at the end: the node stores +0x28, +0x30, +0x38; the build +0x38, +0x30, +0x28.

## Inferred

- Names: perpDexLimits from the closure table of RE-012-node115-dex-named-reads; the field names totalOiCap,
  oiSzCapPerPerp, maxTransferNtl and coinToOiCap are the reply fields of src/info-api (PerpDexLimitsSnapshot), matched
  here to the node offsets by the conversions only (the two USD amounts are divided by 1e6, the size is not).
- Caps keyed by a 4-byte asset index (16-byte rows); the asset to coin name mapping happens inside 0x234fde0.

## Unknown

- What removes the RAX copy and fixes the store order in the node build.
- The real lookup function behind GOT 0x64e6a68 and the real ActionError layout.

## Reproduce

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-015-node115-info-api-dex-limits-reader-297b8c0/harness/Cargo.toml
    python3 -B research/work-items/RE-015-node115-info-api-dex-limits-reader-297b8c0/compare.py work/dl-target

rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units, jemalloc (harness/Cargo.toml).
