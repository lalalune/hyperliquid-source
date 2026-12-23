# RE-004: node 115 book mid-price fold 0x37bf540 (252 B), relocation-qualified match

Issue: 3908 (assets, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x37bf540..0x37bf63c | 252 B | 245 B | yes (0 non-relocation difference bytes; 2 relocation fields, 8 B) |

One new window, `node115-re004-bookmid-assets-37bf540`. census.py refuses extents that overlap the registry or
shards. The two relocation fields are the direct call to 0x46df820 and the `_Unwind_Resume` call. Twin scan: of the
116 252-byte .text FDEs only 0x37bf540 is relocation-qualified against the committed body.

## Shape (observed from the target disassembly)

`<Map<slice::Iter<Rec>, F> as Iterator>::fold` as used by `Vec::extend_trusted` (SetLenOnDrop state: length
pointer, length, buffer in rdx). Records have stride 0x120 (the 0xe38e38e38e38e38f / 2^8 division by 288). For each
record the body loads the word at +0x110, calls 0x46df820 with an sret slot and the record's +0xa8 sub-object, and
stores `(word, m)` at 16-byte stride, where `m = (a & b) + ((a ^ b) >> 1)` with `m = 0` when either returned word is
0 (two cmove). 0x46df820 is the registered RE-006 two-sided best-price reader (`Book<L>::best_iter`, "stepping in place",
research/work-items/RE-006-best-price-22f6370); it is not credited here. The fold has 4 direct callers: 0x2bf40e3,
0x4479eac, 0x54d0d38 and 0x54d6a1c.

## Reconstruction

* `harness/book` (upstream workspace crate): the RE-006 SmallMap and `Book<L>::best` source, generic and without
  `#[inline(never)]`. Observed: with that attribute rustc emits the downstream instance with DEFAULT visibility and the
  fold calls it through a GOT pointer hoisted out of the loop (negative control 1: 252 B, not relocation-qualified,
  18 differing bytes; readelf lines in offline.log); without it the instance is HIDDEN and called directly, as in
  node 115. The 652-byte body stays out of line by size.
* `harness/l1/src/mid.rs`: a 288-byte `Rec` with the book at +0xa8 and the key at +0x110, `mid` written as two
  `map_or(0, get)` words with an `a == 0 || b == 0` guard and `u64::midpoint` (negative control 2, matching on
  `[Some(a), Some(b)]`, gives a 249-byte body), and one private `mid_iter` closure shared by `collect` and `extend`
  users so that they reach one fold instance.

## Inferences (not proven by bytes alone)

* The returned words are each side's best price, so `m` reads as a mid price, 0 unless both sides are quoted. The
  record type, its key and the other 272 bytes are not recovered; all names are inferred.
* Owner: kept under assets. The record holds a book and a key and the callers sit in dex-registry and assets lead
  functions; the owning crate is not established by these bytes. It is a monomorphization of a core generic whose
  closure body is first-party code, following the precedent of RE-004-node115-book-amount-extend (0x37bfc90).

## Reproduce

    python3 RE/census.py --verify
    python3 RE/census.py --verify --rebuild
    python3 RE/checks.py twins
    python3 RE/checks.py neg DEPS_DIR

(RE = research/work-items/RE-004-node115-book-mid-fold.) Toolchain: rustc 1.95.0, opt-level=3, overflow-checks,
lto=thin, codegen-units=256 for hl_bm_l1; only external crate tikv-jemallocator =0.6.0 (global allocator). Harness
source is forbid(unsafe_code) clean-room Rust under MIT; book/src/smallmap.rs is copied from
RE-006-node115-orderbook-best-prices/harness/src/lib.rs.
