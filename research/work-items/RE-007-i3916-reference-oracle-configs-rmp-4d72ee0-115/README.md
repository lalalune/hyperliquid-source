# RE-007 #3916: the owned-Vec MessagePack writer of the reference-oracle configs record, 0x4d72ee0

- Component: risk. Issue: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Question.** 0x4d72ee0..0x4d73516 (1,590 bytes) had no registered window. It is called once, from the registered `ReferenceOracle`
writer 0x50bbd70 (call at 0x50bc079). Which source gives it?

**Result.** The derived `Serialize` of the record `{ d, kto }` of RE-007-node115-reference-oracle-config-change-rmp, instantiated for
`&mut rmp_serde::Serializer<Vec<u8>, C>`, equals it outside its relocation fields: 1,590 bytes, 1,502 equal without masking, 28 fields
(112 bytes). One window is registered. That packet matched the same record for the private writer of `rmp_serde::to_vec` (0x4d737d0).

The config parameter `C` is not determined: the default and the struct-map instance compile to the same bytes (the flag is read at
run time) and both qualify. The stored body is the one the verifier picks by name.

## Observations in the target

- The header is one pushed byte: 0x82 (map of 2) when the serializer's struct-map flag at `+0x1b` is set, else 0x92.
- `d` is written inline: keys `m`, `n`, `r`, `k`, `c`. `k` and `c` are bools that are skipped when false.
- `c` goes to the shared field writer 0x4e0d420 (152 bytes) with four arguments after the result slot: serializer, key pointer,
  key length 1 and the value 1 (`mov r8d, 1` at 0x4d731cd). 0x4e0d420 has five other call sites, in the Vault writer 0x4d7e5d0, the
  VaultChange writer 0x4d806b0 and the reply writer 0x4d8ead0.
- `kto` (3-byte key at 0x916a3b) builds an iterator (ring arm through 0x5800f40) and calls the collect_seq 0x52a3600. That
  function calls the pair writer 0x53139b0 (at 0x52a377b and 0x52a3815), which the source packet shows to call the owned-Vec
  config-change writer 0x4d74060. So the elements are (key, config change) pairs here too.

## What gives the match

`probe/` is the probe of RE-007-node115-reference-oracle-config-change-rmp with two changes.

1. `BoolCompany` (`probe/src/main.rs`): a record with two bool fields that are always written, after six other fields. Every other
   caller of the bool field writer in the probe skips a false value, so the compiler folds the value `true` into the writer and the
   call loses `mov r8d, 1`. The record is a build device, not a claim about a node type; RE-010-i3912-vault-change-rmp uses the same
   device for the same helper.
2. `codegen-units = 64` in `probe/Cargo.toml.in` (the source packet uses the default 16).

| Build | Length of the candidate | Result |
|---|---:|---|
| `BoolCompany`, 64 units (this packet) | 1,590 | equal outside 28 relocation fields |
| no `BoolCompany` (`--cfg no_company`), 64 units | 1,584 | not qualified: the call for `c` has no value argument |
| `BoolCompany`, 16 units | 1,606 | not equal (length) |
| `BoolCompany`, `--cfg split --cfg pc` (only this serializer pinned), 16 units | 1,590 | equal outside relocation fields |

The first two rows are replayed by `verify.py --rebuild`. The last two are scratch builds, made before the unit count was put
in `Cargo.toml.in` (cargo's release default is 16), and are not replayed: a `-C codegen-units` flag cannot serve as a control,
because cargo's own value from the profile overrides it.

## Checks

- `verify.py` (copied unchanged from the source packet): FDE extent, digests, equality outside the relocation fields, every
  literal operand equal to the node's bytes (`r`, `k`, `c`, `kto`), every symbol bound to one node address, and each of the 1,478
  single-byte changes outside the fields rejected.
- `verify.py --rebuild`: the build gives the stored body again; the `no_company` control is not qualified. Output in `offline.log`.
- `tools/catalogue.py` accepts the window as relocation-qualified.

## Called functions

Each called symbol has one node address. Sizes of the probe's function and of the node function at that address:

| Node address | Node bytes | Probe bytes | Function |
|---|---:|---:|---|
| 0x57cdfd0 | 291 | 291 | `rmp::encode::write_map_len` |
| 0x57cee80 | 291 | 291 | `rmp::encode::write_array_len` |
| 0x52efe40 | 205 | 205 | `Serializer::serialize_f64` |
| 0x52f0010 | 112 | 112 | `Serializer::serialize_bool` |
| 0x4e0d420 | 152 | 152 | `Compound::serialize_field` (bool) |
| 0x5800f40 | 102 | 102 | `VecDeque::iter` |
| 0x5963a10 | 142 | 142 | `RawVecInner::reserve::do_reserve_and_handle` |
| 0x57cfd20 | 901 | 926 | `rmp::encode::uint::write_uint` |
| 0x57cf5d0 | 650 | 532 | `rmp::encode::str::write_str` |
| 0x52a3600 | 831 | 1,404 | `Serializer::collect_seq` |

## Limits

- The last three callees differ in size from the node's functions: the probe's own copies of them are not the node's. Callee bodies
  are not compared in this packet.
- The key type of `kto` is the 16-byte stand-in of the source packet. The collect_seq it calls is one of the three callees above.
- Type names are those of the source packet; the node's names and module paths are not established.
- Unwind data is not compared by this verifier.
- The codegen-unit count is a build device, not a claim about the node's crates.

## Reproduce

```
python3 research/work-items/RE-007-i3916-reference-oracle-configs-rmp-4d72ee0-115/verify.py
python3 research/work-items/RE-007-i3916-reference-oracle-configs-rmp-4d72ee0-115/verify.py --rebuild
python3 -m unittest tests.test_i3916_reference_oracle_configs_rmp_4d72ee0_115
```

## Next step

0x366ebe0 (1,411 bytes, unregistered) holds the string `median_reference_oracle_px` beside the `ReferenceOracle` keys; it is the
next candidate from the same record family.
