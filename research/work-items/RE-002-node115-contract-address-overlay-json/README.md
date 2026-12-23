# RE-002 · JSON reader of the contract address overlay: 0x1593130

- Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses,
  exclusive ends. Component bridge.
- Claim status: the byte comparison is an observation. Type and crate names are inferred from callees and callers.
- Static analysis only. The captured binary is never executed, and the harness program is compiled but not run.

## Result

The body is a complete FDE and is equal to the compiler output outside the compiler's own relocation fields. Every relocation
field is resolved in the target.

<!-- table -->

1 function, 1605 bytes.

| Function | Bytes | Raw equal | Fields | Function read |
|---|---:|---:|---:|---|
| `0x1593130..0x1593775` | 1605 | 1469 | 35 | `<&mut serde_json::Deserializer<StrRead>>::deserialize_map of BTreeMap<ShortString, H160 ne` |

<!-- table -->

## Observations

- 0x1593130 is called only by `from_trait` 0x1574f20, the JSON branch of the document reader 0x1503330 of the contract address registry
  0x154d390. It is the twin of the MessagePack reader 0x14b0e20 in
  [RE-002-node115-contract-address-overlay-reader](../RE-002-node115-contract-address-overlay-reader/README.md).
- The panic Locations in this function name `serde_json/src/read.rs:570:9` and `de.rs:1801:17`. In the public release 1.0.152 both lines
  hold the matching statements. In 1.0.154 the first is line 597, so a build with 1.0.154 gives the same instructions but a
  different Location and fails the check here.
- The deserializer has the bytes of the features `raw_value` (24 bytes for the raw buffer) and `unbounded_depth` (a flag at offset 72).

## Implementation

- [names](harness/names/src/lib.rs) holds the value and both readers, [short.rs](harness/names/src/short.rs) the key in a module of its own.
  In the target one of three equal overflow blocks refers to a second copy of the same Location, so that part came from another
  codegen unit. `ShortString::new` is a stand-in for 0x1546aa0: only the call is compared.
- [other.rs](harness/names/src/other.rs) has eight further readers and loops over maps. With them and two codegen units, `BTreeMap::insert` and the
  drop loop of `IntoIter` are inlined, while `insert_entry` and `dying_next` stay calls, as in #115.
- [build.sh](build.sh): rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, v0 symbol names. Two builds in separate directories give
  identical bodies.
- [census.py](census.py) resolves each field from the target. Calls must land on one function start (or the import of the same
  name) per symbol, program and address region, GOT fields on a relocated slot, and constants, vtables and panic Locations must be equal.

## Limits

- The set in other.rs and the number of codegen units are fitted by a search over random small programs. They are not evidence for what
  the node does or for its own setting. This program does not reproduce 0x14b0e20 (2,683 against 2,814 bytes); that one has its own.
- Equal bytes do not name the node's types. Unwind tables, final placement and the callers are outside this packet. No gate change.

## Reproduce

```sh
p=research/work-items/RE-002-node115-contract-address-overlay-json
make fde-index
bash $p/build.sh work/address-overlay-json
python3 -B $p/census.py --write work/address-overlay-json   # objects to census.json and bodies.bin, then recheck
python3 -B $p/census.py                                     # recheck only
```
