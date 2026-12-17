RE-010-i3919-exchange-begin-block-drops-wave6
=============================================

Status: two exchange drop functions are relocation-qualified against node #115. This is a
partial step toward the exchange identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x2c87980 | 113 | 93 / 93 | 5 | 0x2beaa33 (begin-block) |
| 0x247f880 | 215 | 187 / 187 | 7 | 0x2be5744 (begin-block), 0x2c879bf (in 0x2c87980) |

Total 328 bytes, two new windows in research/byte-windows/fp-exchange.json; neither extent
overlapped a registered window. Two clean builds agree. Relocations are bound to their linked
destinations: dying_next 0x244b330, the nested BTreeMap drop 0x246e590 and the iterator drop
guard 0x2432ef0 (registered foundation windows node115-w20-sysroot-mono-244b330,
node115-rsc-246e590, node115-alt-decode2-2432ef0), the VecDeque drop 0x24fe800, 0x247f880
itself, _Unwind_Resume 0x63f0a50, and GOT slots whose RELATIVE values are _rjem_sdallocx 0x635de30
and core::panicking::panic_in_cleanup 0x1680cab. Every 1-bit flip of the linked bytes and every
renamed source symbol is rejected.

Inferences
----------

- 0x2c87980 is drop_in_place of an L1Map into-iterator (the foundation lane's
  src/node115-base/src/l1_map.rs, included verbatim by the probe), with 160-byte entries:
  btree_map::IntoIter<K, V>, or at u32 tag 2 a vec_deque::IntoIter<(K, V)>.
- 0x247f880 is <btree_map::IntoIter<K, V> as Drop>::drop for those entries. It drops two
  String-like Vec<u8> at value +0 and +0x18 and a nested L1Map at +0x30 whose small form frees
  40-byte entries. The probe uses K = [u8; 32] and V = { String, String, L1Map<u64, [u64; 4]>,
  [u64; 6] }.
- The VecDeque drop 0x24fe800 has 18 direct call sites across components (scratch caller scan,
  not archived). The probe reproduces it outside relocations, but it is not claimed here.

Unknowns
--------

The real key and value types (only their sizes and drop shape are fixed) and what begin-block
keeps in this map.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-begin-block-drops-wave6/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
