RE-010-node115-exchange-template-keywords
=========================================

- **Superseded**: [RE-010-i3919-template-keyword-pair](../RE-010-i3919-template-keyword-pair/README.md) matches the
  function. The optional payload is one array of two texts and the map value has one byte.
- **Issue**: #3918 (evm part list evm-p01; the function was allocated to evm by address, but it is exchange code)
- **Target**: artifacts/node/115/hl-node (a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)
- **Window**: 0x4492f10..0x4493241 (817 B, complete .eh_frame FDE), component exchange, no dependency
- **Result**: unmatched same-extent candidate. The rebuild has the same length (817 B), the same 15 relocated fields and
  the same call and data destinations, but 19 unmasked bytes differ (offsets 126..146): two instructions are scheduled
  in a different order. Raw-equal 739 / 817 B. Not relocation-qualified; no gate change.

Observations (offline.log)
--------------------------
- The target allocates a 2-element Vec of references (malloc 0x10), stores the addresses of two String fields
  (self+0x0, self+0x18), and when the 8-byte word at self+0x50 is non-negative (niche of an enum whose payload is two
  Strings at +0x50 and +0x68) reserves 2 more (RawVecInner::do_reserve_and_handle 0x43bd910, element size 8, align 8)
  and appends them.
- It walks the keys of an L1Map at self+0x30 (Small: VecDeque of 32-byte (String, 8-byte) rows; Large: BTreeMap,
  Iter::next 0x37c50e0 out of line), formats each key with the rustc 1.95 template 0x449f16 (open brace, argument,
  close brace) and <&String as Display>::fmt 0x44dbf70 through alloc::fmt::format_inner, and calls
  <&str as Pattern>::is_contained_in 0x43cd5b0 on each text.
- A keyword found in no text returns tag 0x191 with the static str at 0x7d27f6 "unused template keyword" (23 B);
  all keywords found return tag 0x1a2 (the Ok niche of an error enum whose last tag is 0x1a1).
- Owner: research/work-items/RE-011-node115-evm-function-ownership/verdicts.tsv and
  RE-010-i3919-exchange-owned-inventory list 0x4492f10 as exchange (outcome template registration). Callers
  0x448db17 and 0x448ec8c (direct calls).

Source (harness/)
-----------------
- app/src/tmpl.rs: Template::check_keywords, the model above. The error enum and L1Map model come from
  RE-002-node115-l1map-keys-collect (ext/); one variant Msg(&'static str) = 0x191 was added.
- Company functions keep helpers out of line as in #115: company_contains (str contains in the same unit),
  company_reserve (a second element size so do_reserve_and_handle is not specialised), company_iter* in another module
  (btree Iter<String, u64>::next placed in another unit). These are build devices, not claims about the node.
- Profile: rustc 1.95.0, opt-level 3, ThinLTO, codegen-units 3, overflow checks, jemalloc, CARGO_INCREMENTAL=0.

Inferences and unknowns
-----------------------
- Field names (question, description, Extra::Pair) and the map value type (u64 stand-in, 8 bytes) are not proven.
- The remaining difference: #115 computes self+0x68 after loading the Vec pointer and length; the rebuild computes it
  before. Source forms tried in scratch without closing it (not logged): keys() vs iter(), extend([a, b]),
  extend_from_slice(&[a, b]), extend over iter/cloned/once-chain, Vec::from and to_vec for the first two, a nested
  struct payload; codegen-units 2, 4, 5, 8. Only the form committed here reached 817 B with this one difference.

Reproduce
---------
    python3 run.py --build OUT && python3 run.py --write OUT   (rebuild and re-extract, see offline.log)
    python3 run.py --verify                                   (recheck the committed body against #115)
