# RE-002 · MessagePack reader of the contract address overlay: 0x14b0e20 and its key reader 0x14ae7a0

- Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses,
  exclusive ends. Components bridge and foundation.
- Claim status: the byte comparison is an observation. Type and crate names are inferred from callees and callers.
- Static analysis only. The captured binary is never executed, and the harness program is compiled but not run.

## Result

Both bodies are complete FDEs and are equal to the compiler output outside the compiler's own relocation fields. Every
relocation field is resolved in the target.

<!-- table -->

2 functions, 4619 bytes.

| Function | Bytes | Raw equal | Fields | Function read |
|---|---:|---:|---:|---|
| `0x14ae7a0..0x14aeead` | 1805 | 1687 | 31 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of ShortString (map key)` |
| `0x14b0e20..0x14b191e` | 2814 | 2662 | 41 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of BTreeMap<ShortString, H160 newtype> (con` |

<!-- table -->

## Observations

- 0x14b0e20 is called only by the generic document reader 0x1503330, whose only caller is the contract address registry 0x154d390.
  It reads a map, or an array of pairs, into a `BTreeMap`. A repeated name replaces the earlier address.
- A key is read as text by 0x14ae7a0 and passed to 0x1546aa0, which returns 16 bytes. Keys are ordered as one unsigned 128-bit number.
- A value is 20 bytes. It is read by 0x14aa290 with the public `impl-serde` 0.4 function `deserialize_check_len` and an exact length of
  20, so text needs 40 hexadecimal digits. The value is a newtype around `primitive_types::H160` here, which gives the target's
  body. The same program with a bare H160 gives 2,205 bytes in place of 2,814.

## Implementation

- [names](harness/names/src/lib.rs) holds the key, the value and both readers; rmp-serde 1.3.0, serde 1.0.229 and primitive-types 0.12.2
  are the public crates already vendored in this repository. `ShortString::new` is a stand-in for 0x1546aa0: only the call is compared.
- [other.rs](harness/names/src/other.rs) reads addresses in five further containers. With it and two codegen units, `BTreeMap::insert` lands
  in the unit of its caller and is inlined, while `VacantEntry::insert_entry` stays a call, as in #115. A program with only the MessagePack
  reader gives 2,540 bytes for each of 2, 3, 4, 5, 6, 8, 16 and 32 units.
- [build.sh](build.sh): rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, v0 symbol names. Two builds in separate directories give
  identical bodies.
- [census.py](census.py) resolves each field from the target. Calls must land on one function start (or the import of the same
  name) per symbol, program and address region, GOT fields on a relocated slot, and constants, vtables and panic Locations must be equal.

## Limits

- The five containers of other.rs and the number of codegen units are fitted by a search over random small programs. They are not
  evidence for what the node reads or for its own setting.
- Equal bytes do not name the node's types. 0x1546aa0 (2,058 bytes) has no window and gets no credit here.
- The JSON twin 0x1593130 (1,605 bytes) is not matched. Its deserializer has the `raw_value` and `unbounded_depth` fields of
  serde_json 1.0.154. This program gives 1,374 bytes; the best other program gives 1,507 and differs only in the drop loop of the
  `BTreeMap`, which the node has inlined there.
- Unwind tables, final placement and the callers are outside this packet. No gate change.

## Reproduce

```sh
p=research/work-items/RE-002-node115-contract-address-overlay-reader
make fde-index
bash $p/build.sh work/address-overlay
python3 -B $p/census.py --write work/address-overlay   # objects to census.json and bodies.bin, then recheck
python3 -B $p/census.py                                # recheck only
```
