# RE-012 #3927, dec24 wave 18: constructors of the profiled mutex (4 FDEs, 4,126 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: one generic constructor with four value types. Every byte outside the relocation fields is equal over each
  complete `.eh_frame` FDE, and `tools/unwind_compare_115.py` gives `equal` for all four.

| FDE | Bytes | Component | Value | Name |
| --- | ---: | --- | --- | --- |
| `0x2502780` | 972 | node-runtime | one counted pointer | `validator_gossip_priority`, `nv_gossip_priority` |
| `0x2502b50` | 1,002 | node-runtime | hash map, 40-byte buckets | `tx_hash_to_seq_num` |
| `0x2502f40` | 1,211 | node-runtime | 0x70 bytes | `node_gossip_priority_config` |
| `0x16eeaa0` | 941 | evm-rpc | 0x88 bytes | construction site |

## Observed

- The names and locations come from the callers: `node/src/startup.rs:122:40`, `node/src/nv_stream.rs:143:22`,
  `node/src/consensus/server.rs:90:42` and `node/src/node.rs:302:52`. The only direct caller of `0x16eeaa0` is
  `0x175ceb0`, registered as the initializer of the evm-rpc expensive call limiter.
- All four format `profiled_mutex/{}/acquire_all` (`0x438af2`) and call the lock identity constructor `0x154c700`, the
  observer constructor `0x1548bb0` (limit 1.0, then 0.8 and a flag) and the lock identity drop `0x15516f0`. They store
  a boxed 24-byte closure and an empty table, and set the enable byte.
- `0x2a03210`, which drops the hash map, only frees its table: buckets of 40 bytes, no hasher state.

## Method

- The body follows `RE-012-node115-profiled-mutex-site-constructors`, which matched two other instances. The harness is
  a new crate with layout stand-ins; it needs none of the registry crates of that packet.
- Edition 2024 is a build condition for the crate with the constructor. The formatted name is a temporary of the tail
  expression, and that edition drops it before the locals. Control: the same source with edition
  2021 gives 1,033, 1,033, 1,247 and 986 bytes at 4, 6, 8 and 16 units, and none match.
- The constructor that takes a `&str` holds the body itself. The one named after its site passes the value and the name
  by value to a second function that is inlined.

## Inferred, not established

- Field and type names. The value types are stand-ins that fix size, how they are dropped and whether that can unwind.
- The closure body of the harness is not compared.
- Six codegen units are a build condition; scratch builds at 4, 6, 8 and 16 gave the same result.

## Not matched

`0x2502450` (752 B, evm-rpc `method_router.rs:58`) is the same constructor for an empty value. The best model has the
same instructions with another stack layout. No window is claimed for it.

## Checks

`verify.py` checks the target digest, the complete FDEs, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed bodies. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus
24 structural corruptions.
