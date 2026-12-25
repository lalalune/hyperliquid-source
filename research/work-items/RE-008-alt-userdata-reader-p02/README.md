# Orderbook UserData MessagePack reader and its sequence visitor (partial; 6 windows)

Question: which source gives the MessagePack reader of `book::UserData` at `0x1bc2bc0`
(5,373 B, with copies `0x316eb30` and `0x49cc590`) and the 494 B helper it calls at
`0x184f9e0` (copies `0x2fd6640`, `0x4827250`)? All six were unregistered (foundation part
lists p01 and p02).

## Result (partial; no gate changes)

| Component | Windows | Bytes | Raw-equal bytes |
| --- | ---: | ---: | ---: |
| orderbook (first-party) | 6 | 17,601 | 16,504 |

* `0x1bc2bc0`, `0x316eb30`, `0x49cc590`: equal, outside their recorded relocation fields, to
  `rmp_serde::Deserializer<ReadRefReader<[u8]>>::any_inner::<UserData::__Visitor>`.
* `0x184f9e0`, `0x2fd6640`, `0x4827250`: equal to
  `UserData::__Visitor::visit_seq::<SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>>`.
  This body carries no name text (both fields default), so the census credits it only through
  its callers: in #115 each copy has exactly one direct caller, inside the matching
  `any_inner` window (`0x1bc399a`, `0x316f90a`, `0x49cd36a`; rule `sole-caller` in
  `census.json`). Its two thread-local fields (RandomState keys) are recorded GOTTPOFF
  relaxations, as in the p07 census this one is forked from.

Every number above is in `offline.log`. The comparison masks relocation fields; the masked
values are checked by kind (function, data, jump table, thread-local offset) against #115, as the
parent census does. The census is restricted to the six starts in `plan.json` (key `only`).
`owners.tsv` lists these starts as `lead, crate:rmp_serde/serde_core` by panic location only; they
are monomorphizations over the derived visitor of a first-party record, credited to the record
component as `RE-008-alt-exchange-book-multi` credits the other `UserData` readers (orderbook).

## What the binary shows (observations)

* The 494 B visitor decodes element 0 through the `Ntl` u8 visitor (`0x25dec70`) and element 1
  through the `SeqMap<Perp, PerpData>` u8 visitor (`0x2b65140`), and it never drops a decoded
  map on error. So the declaration order is `e` then `a`.
* With the order `a, e` (control A) our reader is 6,020 B and the visitor 792 B.

## Source changes against `RE-008-alt-exchange-book-multi/harness`

1. `l/src/book.rs`: `UserData { e: Ntl, a: SeqMap<Perp, PerpData> }` (was `a, e`).
2. `l/src/exch.rs`: `SeqMap::default()` is `SeqMap(IndexMap::default())` (was
   `IndexMap::with_hasher(S::default())`). With the old form (control B) both functions have the
   right length but differ in register choice (rcx/rdx) and in one instruction order, so no
   body is equal. This is a build observation: `IndexMap::default` goes through
   `with_capacity_and_hasher(0, ..)`.

## Reproduce

    bash research/work-items/RE-008-alt-userdata-reader-p02/rebuild.sh OUTDIR
    python3 research/work-items/RE-008-alt-userdata-reader-p02/census.py --verify
    python3 -B -m unittest -v tests/test_orderbook_userdata_reader_p02_115.py

`rebuild.sh` builds the packet and both controls with rustc 1.95.0 (`--release --offline --locked`,
`CARGO_INCREMENTAL=0`, `-C save-temps -C symbol-mangling-version=v0`), probes the six starts and
rechecks the saved bodies against the fresh objects. It restores the two edited lines on exit.

## Unknowns

* The JSON reader of the same record (`0x1e94860`, 2,983 B) is still unmatched; it is the next
  candidate for the same field-order change.
* Whether the node source spells the default as `IndexMap::default()` or something that lowers
  the same way is not decided by these bytes.
