# RE-001 #3906 · serde's writer of a buffered value in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which published code is 0x46f83a0 (3,189 bytes), the open one of the
five functions at 0x46f5570 to 0x46f9487?

## Result

`<serde::private::ser::content::Content as Serialize>::serialize` for rmp-serde's
`&mut Serializer<&mut FallibleWriter>`, the writer behind `rmp_serde::to_vec` and
`to_vec_named`. serde buffers a value in a `Content` when an enum with an
internal tag holds an enum with tuple or struct variants.

The complete `.eh_frame` range 0x46f83a0..0x46f9015 is equal outside the
relocation fields of the compiled body. 2,991 of 3,189 bytes are equal before
any field is filled, and the 50 fields hold the remaining bytes.

The neighbours agree. 0x46f7750, 0x46f9020 and 0x46f9280 are registered as the
same method for other writers (RE-002-node115-deps-wave-codec). The direct
callers are rmp-serde and serde generics already compared elsewhere: 0x4190970,
0x41b82c0, 0x41d0e50, 0x4676200 and 0x467e6c0, and the function itself.

## Codegen units

The source is published code; only the split into codegen units was unknown.
Earlier harnesses give this instance 3,066 to 3,723 bytes. Two differences from
the target pointed to the split:

- The target calls `serialize_f32` 0x4199190 and `serialize_f64` 0x4199450,
  which hold rmp's float writers inline. Our 59-byte wrappers called them and
  were themselves built into the caller. So `rmp::encode::dec` shares a unit
  with `rmp_serde::encode`. The addresses of `write_str` (0x41c6110) and
  `serialize_bytes` (0x4199e30) say the same for `str` and `bin`.
- In the `bool` arm the target calls `Marker::to_u8` 0x3d52310 after the
  capacity check. 0x3d52310 stands among the functions of `rmp::encode`
  (0x3d4f490 to 0x3d52310), so `write_marker` was imported from a unit
  that holds neither `Content` nor `rmp_serde::encode`.

rustc merges units by size. The harness therefore has four modules of plain
integer functions, `bulk0` to `bulk3`, whose sizes were chosen with the merge
rule of [cgusim.py](../RE-012-node115-tcp-write-polls/cgusim.py) so that the
modules fall as above. They are a build device and claim nothing about the
node's source. So are the types in `wire` and `rates` and the two writers into
`std::io::Sink`, which only separate two modules of equal size.

Negative controls, the same tagged type and records with other merges (units;
functions per bulk module). The first row had no JSON writer and two more MessagePack writers.

| Units | Bulk | `serialize_f64` | This function |
|---:|---|---:|---:|
| 16, 4, 2 | none | 59 | 3,221 / 3,226 / 3,300 |
| 6 | 39, 28, 13 | 486 | 3,194 |
| 6 | 32, 21, 19 | 59 | 3,157 |
| 7 | 45, 44, 21, 19 | 59 | 3,349 |
| 7 | 35, 32, 20, 19, without the `Sink` writers | 486 | 3,397 or 3,189, by crate name |
| 7 | 35, 32, 20, 19 | 486 | **3,189** |

## Build

rustc 1.95.0, ThinLTO, overflow checks, 7 codegen units, the prefixed jemalloc
calls and the locked vendored serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14 and
serde_json 1.0.154.

## Checks

`census.py` runs the comparison of RE-002-node115-serde-family-b on `extra.tsv`.
Besides the bytes outside the fields it checks every field's operand in the
target: calls end on function starts, constants and strings are equal, the jump
table sends each index to the same offset. `--verify` flips one byte outside
the fields and expects a mismatch. Two separate builds gave the same objects.

```sh
p=research/work-items/RE-001-node115-buffered-content-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/content-writers
python3 -B "$p/census.py" --verify work/content-writers/objects
```

## Gaps

The names of called helpers are not proved, only that each call lands on a
function start. The same build also gives a 483-byte `serialize_f32` equal to
0x4199190 outside its fields; it is not registered here. 0x46f5570 is the same
method for indented JSON by its strings and calls (8,661 bytes; this build
gives 7,273) and stays open. The unwind record is not compared here. No gate
changes.
