RE-012 / 3921: margin-table query 0x297c430
============================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete FDE 0x297c430..0x297c65c (556 B) matches a rebuilt function outside its 7
  relocation fields: 528 raw-equal bytes, 28 relocation bytes, 0 other differences (offline.log).
  Newly registered, component info-api (owners.tsv: lead info-api, all callers first-party).
  No progress gate is requested.

Observed
--------

- Callers: 0x2a51eb3 and 0x2a5227a (direct calls). Arguments: result pointer, a query by pointer
  (String cap/ptr/len at +0/+8/+0x10, u32 table id at +0x18), the state pointer.
- DEX lookup through GOT slot 0x64e6a68 with the registry at state +0x1330 (the same lookup as
  RE-012-i3921-clearinghouse-state-by-dex); a non-0x1a2 tag copies the 112-byte error to result +0x10
  and writes 1 at result +0.
- The id check of src/clearinghouse/src/margin_table_registration.rs check_table_id: ids below 50 pass;
  otherwise the custom table (VecDeque of (u32, 64-byte row) at DEX +0x30, B-tree when the word is
  i64::MIN) must contain the id. The VecDeque search is the direct call to 0x4556c50
  (VecDeque::binary_search_by, window node115-risk-margin-search-4556c50); the B-tree search is inline.
- Hit: resolve through GOT 0x64e6dc0 into a 32-byte temporary, then view through GOT 0x64e6dc8 written
  at inner +8; inner tag 0x1a2. Miss: the id at inner +4, then tag 0x16a. Both arms share one tag store
  (tag held in bp) and one copy of the 112-byte inner result to result +0x10; result +0 is zeroed.
- The query name is freed with sdallocx (GOT 0x64df4a0) on every exit, including the unwind pad.

Inferred (source shape that reproduces the bytes)
-------------------------------------------------

- Query destructured first; lookup(..).map(|dex| table_view(dex, id)).
- The miss error comes from a From conversion defined in another crate that rustc does not inline
  before LTO. Pre-link memcpyopt then forwards its return slot, so the id is stored before the tag.
  Building the error in the same crate stores the tag first and the two tag stores do not merge
  (0.905, variants/error-in-crate.rs; that variant also uses an in-crate Error).
- The resolved temporary is declared before the check (let r; check?; r = resolve(..); Ok(view(&r))).
  Scoping it inside the Ok expression leaves its lifetime end in the invoke's normal destination, so
  the 0x1a2 constant is set after the view call (0.977, variants/resolved-in-block.rs, built with
  harness/err.rs).
- Error, Sub, View, Resolved and the extern lookup/resolve/view declarations are stand-ins with the
  observed sizes and offsets; their names and other variants are not established.

Unknown
-------

- The real error enum and conversion, and the view type. Scratch variant scores in offline.log are
  instruction-text similarity ratios, not byte comparisons.

Reproduce
---------

    python3 verify.py --self-test
    python3 verify.py --rebuild --self-test

rebuild_match.py is the copy in RE-012-i3921-l1map-option-clear-2f0ed60 (single-callee control).
