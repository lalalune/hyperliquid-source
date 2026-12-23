# RE-002 · MessagePack encoders of the exchange record Annotation: 0x274b060 and 0x5177db0

- Component exchange. Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: the byte comparison is an observation. The type name `Annotation` and its field names come from the library named below.
- Static analysis only. The captured binary is never executed, and the harness program is compiled but not run.

## Result

Both bodies are complete FDEs and equal the compiler output outside its own relocation fields. They are the same function, once per
serializer copy in the node. All 17 fields of each are resolved in the target.

| Function | Bytes | Raw equal | Fields | Callers |
|---|---:|---:|---:|---|
| `0x274b060..0x274b304` | 676 | 608 | 17 | 0x224e8d0 (`collect_seq`), 0x293fde0 (`serialize_field`) |
| `0x5177db0..0x5178054` | 676 | 620 | 17 | 0x52753c0 (`collect_seq`), 0x5ab0040 (`serialize_field`) |

The function counts the fields that differ from their default, writes a map header or an array header with that count, and then writes the
present fields in the order `l` (time), `c`, `d`, `n` (text) and `k` (list). Each key is written only in the named form.

## Implementation

- The source is the type library of [RE-002-node115-trading-state-encoders](../RE-002-node115-trading-state-encoders/README.md), unchanged
  in its types. Its function `all` hands each type to seven writers. [build.sh](build.sh) keeps one of them, `rmp_serde::to_vec_named`, and
  splits every crate into 4 codegen units. In 16 units with all seven writers these two bodies do not appear.
- rustc 1.95.0, opt-level 3, overflow checks, ThinLTO. Two builds in separate directories give identical bodies.
- [census.py](census.py) resolves each field from the target: a symbol is bound to one function start per copy, and the five key texts must
  be equal. The two copies bind the same six callees to two disjoint sets of functions, for example `rmp::encode::write_str` to 0x25e8750
  and 0x57cf860.
- Controls: the check fails for a target shifted by one byte either way and for a single flipped bit outside the fields.

## Limits

- The writer list and the number of codegen units are fitted build parameters, not evidence for the node's own build.
- The same build reproduces other open encoders that other workers have claimed. They are left out.
- Callee names come from the source symbols. Callees with no own window get no credit here.
- Unwind tables, final placement and the callers are outside this packet. No gate change.

## Reproduce

```sh
p=research/work-items/RE-002-node115-annotation-record-encoders
make fde-index
bash $p/build.sh work/annotation-encoders
python3 -B $p/census.py --write work/annotation-encoders   # objects to census.json and bodies.bin, then recheck
python3 -B $p/census.py                                    # recheck only
```
