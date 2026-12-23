# RE-002 #3929 · rmp-serde L1Map pair sequences of the Action writers

Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component foundation, dependency vendored-crates (rmp-serde 1.3.0, serde_core 1.0.229).
All addresses are ELF virtual addresses; extents are complete .text FDEs.

## Result

67 #115 functions, 27,154 bytes, agree with one build in every byte outside compiler
relocations, and every checkable referent agrees (`offline.log`, `records.json`).

* **10 windows, 13,742 bytes, are newly covered**: the L1Map pair-sequence writers
  0x21fb050 (1,321 B), 0x21ffb50 (1,293 B), 0x22132c0 (1,260 B), 0x2220090 (1,124 B),
  0x224d0d0 (1,320 B), 0x2252d90 and 0x225e910 (1,147 B each), and the serde_core
  `Serializer::collect_seq` default bodies 0x257d860, 0x461eea0 and 0x501bec0 (1,710 B each).
* **57 windows, 13,412 bytes, were already covered** by automatic exact or differing-callee
  copy entries. This compiled-from-source packet replaces them; each replaced entry is kept
  in full under `prior_candidate` and its component is kept. They are rmp-serde
  `serialize_newtype_variant` (143/153/322/339/345 B), `serialize_newtype_struct` (658 B x4),
  `Compound::serialize_field` (277/280 B) instances, plus two 667-B collect_seq bodies.

## How the owner was found

0x2220090 is called from 0x227bd70 (`serialize_newtype_variant`, registered by RE-010),
which is called at 0x28e858e inside the BufWriter VoteGlobalAction writer (0x28e7450,
RE-001-node115-vote-global-rmp-pair) with the name `VoteGlobalAction` (16 B at 0x454da0)
and variant index 7: `h`, `L1Map<UnvalidatedString, u32>` in
src/node115-alt-trading-action-serialize. The ring branch of 0x2252d90 divides by 33
(multiplier 0x0f83e0f83e0f83e1), the size of `(Hash, bool)`: variant `r`. Observed: the four
0x22xxxxx collect_seq bodies call the out-of-line `btree::map::Iter::next` (0x238c4b0,
0x238f310) and out-of-line rmp-serde tuple writers.

0x21ffb50 is called only from 0x21f3b70 (struct-variant field writer), called from 0x28e7450 with
variant index 89 `TT` and field `s`: the key is a one-byte enum written as `usdtUsdcPx` (10 B at
0x5f68df) for tag 0 and `nativePx` (8 B at 0x4596a0) for tag 1; the 56-byte ring element holds
the key at 0 and a 48-byte value at 8. 0x2229530 (not matched, see below) wraps each value in
`serialize_newtype_struct` with the name `UnvalidatedCollection` (21 B at 0x5eebc4).

## Build

`harness/` serializes `VoteGlobalAction` and the whole `Action` enum of
src/node115-alt-trading-action-serialize through three writers: `Serializer<&mut BufWriter<File>>`
with struct maps, `to_vec_named` and an owned `Serializer<Vec<u8>>`. rustc 1.95.0, release,
ThinLTO, overflow checks, default codegen units, jemalloc, `--locked` (rmp 0.8.14).

`verify.py --build DIR` copies the harness to DIR/harness and the action crate to
DIR/harness/actc (a workspace member, so cargo hashes its relative path and the result does not
depend on DIR), and makes repository paths absolute. In that copy it

1. replaces the L1Map iterator (`Either` of a mapped VecDeque iterator and the BTreeMap
   iterator) by `iterator.rs`: one enum matched inside `next()`;
2. applies the two `LAYOUT` corrections: `liquidator_to_assets` values are
   `UnvalidatedCollection<BTreeSet<Asset>>`, and VoteGlobalAction `TT.s` is keyed by
   `ScalarKind` (`scalar_kind.rs`: `UsdtUsdcPx`, `NativePx`, camelCase) instead of `Index`.

The shared crate itself is not changed; its owners may want to adopt these corrections.

Inference: the #115 L1Map iterator has this matched-enum shape. Evidence: with the crate's
unchanged `Either` iterator (`--control either`) 57 of the 67 records are reproduced; the 10
not reproduced are exactly the 10 newly covered windows. Without the layout corrections
(`--control no-layout`) 61 of 67 are reproduced; the 6 missing are 0x21ffb50, 0x22132c0 and the
four 658-B `serialize_newtype_struct` bodies. In the Either build the ring branch
folds a null test that #115 keeps (`lea; test r13, r13; jne` after the element pointer).
The same shape matched in RE-002-i3929-rmp-seq-layouts.

Not matched: 0x2229530 (1,467 B, `liquidator_to_assets`) differs from the build only in one
landing pad (`test r13, r13; jg` in #115, `lea rax, [r13*2]; test rax, rax; jne` built). The
CGU placement of seven 308-B `serialize_newtype_variant` copies and 0x529bdc0 / 0x52ad1e0 depends
on cargo metadata hashes; a scratch layout matched them, this packet layout does not.

Not claimed: nominal type identity of keys and values (equal code shows equal layout and
equal serializer calls), the node's own Serialize impls, instances for other writers.

## Reproduce

    python3 research/work-items/RE-002-i3929-rmp-l1map-action-seq/verify.py
    python3 research/work-items/RE-002-i3929-rmp-l1map-action-seq/verify.py --build DIR [--write]
    python3 research/work-items/RE-002-i3929-rmp-l1map-action-seq/verify.py --build DIR --control either
    python3 research/work-items/RE-002-i3929-rmp-l1map-action-seq/verify.py --build DIR --control no-layout
    python3 research/work-items/RE-002-i3929-rmp-l1map-action-seq/verify.py --register

The first command replays without a compiler. Controls in every replay: one flipped byte
outside relocations (3 per record), a start shifted by one byte and one dropped relocation
are each rejected for all records.
