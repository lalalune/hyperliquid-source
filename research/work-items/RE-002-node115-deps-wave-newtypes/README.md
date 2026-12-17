# RE-002 #3929 · Nested Serde newtypes and records in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation. All credit is `vendored-crates`.
Question: which Serde instantiations produce the most repeated
unregistered function shapes?

## Evidence

Masking external rel32 and RIP operands groups the unregistered FDEs by
shape. At ELF VA 0x211f950 (366 bytes, 54 copies) and 0x211ef80 (400
bytes, 40 copies) the code tests a tag for 0x13, follows a box, tests 0x13
again and frees both 32-byte boxes. This is `Content::Newtype` opened twice
by `ContentDeserializer::deserialize_newtype_struct`.

`src/main.rs` deserializes one, two and three nested newtypes, records,
tuple structs and enums through untagged and internally tagged wrappers,
with serde_json and rmp-serde errors. Linking matters. With the types in a
library crate the 366-byte body was 369 bytes: its three inner calls went
through the GOT. In a single binary crate they are direct calls and the
bodies agree. The target therefore calls non-exported functions there. This
does not identify its crate layout.

| Crate | Kind | FDEs | Extent | Raw-equal |
|---|---|---:|---:|---:|
| serde 1.0.229 | methods | 263 | 104,840 | 94,579 |
| serde_core 1.0.229 | methods | 49 | 11,974 | 10,056 |
| serde_core 1.0.229 | drop glue for buffered content | 50 | 15,179 | 13,471 |
| rmp-serde 1.3.0 | drop glue for errors and results | 5 | 378 | 295 |
| Total | | 367 | 132,371 | 118,401 |

The 367 complete FDEs come from 64 compiled shapes. All differences lie in
four-byte relocation fields, which stay masked. No destination is claimed.
Candidate selection rejected 55 matches whose symbols belong to probe types
or plain sysroot glue. No matched function refers to a first-party panic
Location. When one body matched under two relocation shapes, the shape with
more equal bytes was kept.

Inferences: the payload types are stand-ins. A match fixes the size, niche
and error type of an instantiation, not the node type or its caller.
The vendored tree supplies rmp 0.8.15 where the target records 0.8.14. No
`rmp` function is credited. Crates are MIT OR Apache-2.0 (serde, serde_core,
serde_json) and MIT (rmp-serde). The allocator adapter is the MIT probe
already used by the BTreeMap census.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-newtypes
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_newtypes_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean builds to select identical records.
It excludes rows registered by other packets, so later registrations can
shrink its output. Build results are in [offline.log](offline.log).

Open: relocation destinations, the 69-copy 666-byte shape at 0x211e860 whose
inner call is a separate `deserialize_string`, and all first-party callers.
No component gate changes.
