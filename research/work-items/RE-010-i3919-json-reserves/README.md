# RE-010 #3919 · JSON readers of Reserves

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. Static comparison of two complete
functions. No captured or probe program ran.

## Result

| FDE | Bytes | Equal before placement | Outside relocation fields | Struct name in the image |
| --- | ---: | ---: | ---: | --- |
| [0x1f79e50, 0x1f7ae07) | 4,023 | 3,718 | 3,699 / 3,699 | `struct Reserves` |
| [0x40fc190, 0x40fd145) | 4,021 | 3,709 | 3,697 / 3,697 | `struct Reserves` |

Each is serde_json's `deserialize_struct` with a derived visitor inlined. The
sources are [first.rs](first.rs) and [second.rs](second.rs), plain
`#[derive(Deserialize)]` structs added to the reader crates of
[RE-002](../RE-002-node115-elf-json-struct-readers/README.md). Unwind programs,
personality and LSDA call sites are equal as well.

## Observations

* Reserves reads a flag `u`, a u64 `p` (also `pif`) and a map `t` (also `ttr`),
  in that order in the list form. A missing `u` is false (no error path), a
  missing `p` or `t` is an error. The map has the 64-entry ring or tree
  form; +0x954 in 0x40fc190 frees 184 bytes for each ring slot.
  Its pairs own nothing: neither form has a drop loop over values.

## Inferences and assumptions

* The pair is given as `(u64, [u64; 22])`. Only its size, its 8-byte alignment and
  the absence of drop glue are established. The key and value types stay open.
* `keep_iterator` is a build device. Without a second consumer of the tree
  the drop of the tree is a call instead of inlined code. It says nothing about the node.

## Comparison and controls

[check.py](check.py) uses the matcher of the older packet: equal bytes outside
fields, and for every field the string, switch table, vtable, panic location or
function it refers to. Each body fits one FDE of its size only. The struct
name is read through the matched naming function. Of the called functions
20 per reader are known to the older packet and all go to its addresses. The
others are listed in [offline.log](offline.log); each has one destination.
The two map readers go to 0x2d86d50 and 0x3c75e50. Every flipped
byte outside a field is rejected, and so is every operand moved by 0x10000 but
the `_Unwind_Resume` calls, which the matcher leaves by name. Declaring `p` before `u`
gives different functions of 4,023 and 4,037 bytes; both are rejected.

[records.json](records.json) has models, fields and records,
[bodies.bin](bodies.bin) the object bodies in record order.

## Reproduce from repository root

```bash
p=research/work-items/RE-010-i3919-json-reserves
for d in work/rsv-a work/rsv-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "$d" | cmp - "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0, Python 3.12.3, pyelftools. `--record` rewrites records and
bodies, `--register` writes the two registry rows.

## Remaining gaps

Field meanings, the element type of `Reserves.t`, the real newtype names, and
the MessagePack readers of the same structs. No gate change.
