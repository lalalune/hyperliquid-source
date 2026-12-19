RE-001 node #115: Clearinghouse Oracle field writers (psro, pmpo/pmep, mpcg)
=============================================================================

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: neither the node nor the rebuild is executed. Component risk
(Clearinghouse Oracle, #3929); found on the orderbook-p02 part list (#3915), where it was allocated by address.

What is registered
------------------

15 complete `.text` FDEs, 5,313 bytes, all newly registered: the out-of-line
`rmp_serde` `Compound::serialize_field` instances that the Oracle MessagePack writers call
for their last four fields. #115 holds three copies of the Oracle writer pair, so each
field writer appears three times:

| Field | Value type (model) | Serializer | Bytes | Windows |
| --- | --- | --- | ---: | --- |
| psro | `L1Map<u64, Spot(usize)>` | owned `Vec<u8>`, key stored as an immediate | 395 | 0x520a6d0 0x2e470c0 0x3919330 |
| pmpo, pmep | `L1Map<u64, Px(u64)>` | owned, key pointer as argument | 410 | 0x520a530 0x2e47800 0x3919be0 |
| mpcg | `L1Map<[u64; 2], ErrDurGuard>` | owned, key stored as an immediate | 410 | 0x520bba0 0x2e49310 0x391a550 |
| psro | `L1Map<u64, Spot(usize)>` | borrowed `&mut Vec<u8>`, rip-relative key | 280 | 0x520cb30 0x2e476e0 0x391b660 |
| pmpo, pmep | `L1Map<u64, Px(u64)>` | borrowed, key pointer as argument | 276 | 0x520bd40 0x2e479a0 0x3919d80 |

Observations (target)
---------------------

* Callers: 0x520a6d0, 0x520a530 (twice), 0x520bba0 from the owned Oracle writer 0x5180290;
  0x520cb30, 0x520bd40 (twice) from the borrowed writer 0x5180a30 (both registered by
  RE-001-node115-oracle-writers). The other two regions repeat the pattern: owned parents
  0x2d18590 and 0x38b8ee0, borrowed parents 0x2d18e80 and 0x38b9390. In all six parents the
  calls follow the keys msoe (0x45a1ac) and lmpe (0x45a10c), and the key-argument calls pass
  pmpo (0x45a000) and then pmep (0x45a050). The borrowed psro writers load the key from
  0x45a048 (psro); the borrowed mpcg writers (0x520d3d0, 0x2e48b30, 0x391ad00) are already
  registered by RE-009-i3923-risk-oracle-mpcg-l1map-115 and are not part of this packet.
* All 15 bodies are equal to the rebuild outside relocation fields (5,171 bytes raw-equal).
  The three key literals (psro) are equal on their 4 bytes.

Inferences and limits
---------------------

* The source is the Oracle model of RE-001-node115-oracle-writers (`replies.rs`), unchanged.
  It routes these four fields through an `#[inline(never)] fn field` wrapper around
  `serialize_field`; the compiled wrappers are these bodies. The wrapper is a build device,
  not a claim about the node source: in #115 the bodies may be `serialize_field` itself.
* Value types are the model's stand-ins; only the map shape reaches these bodies.
* Callees are not shown equal: the value writers (`collect_map` for each map, 799 to 1,596
  bytes in #115, 1,232 or 1,327 bytes or inlined in the rebuild), `rmp::encode::write_str` and
  `do_reserve_and_handle`. Two calls land on a byte-equal callee (offline.log lists all).
* The three copies of each body are identical outside relocations and are reached from three
  copies of the same parent; which crate instance each copy belongs to is not established.

Reproduce
---------

```sh
python3 research/work-items/RE-001-node115-oracle-field-writers/verify.py --self-test --rebuild
python3 tools/run_tests.py --only tests/test_oracle_field_writers_115.py
python3 research/work-items/RE-001-node115-oracle-field-writers/register.py
```

`verify.py --rebuild` runs RE-001-node115-oracle-writers/build.sh (rustc 1.95.0, offline,
locked, ThinLTO, 16 codegen units, the RE-006 TWAP harness vendor tree) into a temporary
directory and finds every stored body with the same relocation rows (compiler symbol hashes
removed). `--self-test` rejects six damaged copies (extent, start, digest, relocation list,
one literal byte, one body byte). `offline.log` records the run. MIT.
