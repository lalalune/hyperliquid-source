# RE-002 #3929 · rmp-serde container serializers in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation. Credit is `vendored-crates`: rmp-serde 1.3.0 and serde_core 1.0.229.
Question: which upstream functions write the node map, set and pair-list fields as MessagePack arrays?

## Evidence

Between 0x52c1b90 and 0x52ee940 the node has many functions of 1.1 to 2.3 KB. Each takes a collection that is
either a ring buffer of pairs or a B-tree (two iterator paths after `cmp qword ptr [rdx], 2`), writes an array
header with `rmp::encode::write_array_len`, and writes each pair as a two-element array. A second path collects
into a byte vector when the length is unknown. Their direct callers are struct
serializers, some with flattened fields. This is `<&mut rmp_serde::encode::Serializer<W, C> as Serializer>::collect_seq` with
`(K, V)::serialize` from serde_core inlined. The element stride, the key and value offsets and the element
calls fix the stand-in layout of each copy.

`lib/lib.rs` defines stand-in records: `Rec<W, N, G>` keeps its serializer as a call and `Key<W, N, G>` has it
inlined. The `fam/*` crates write 94 containers of these records under plain and flattened hosts.
`src/main.rs` links one crate per family. `src/joined.rs` links the same families into one crate together with
the node Action serializer of `src/node115-alt-trading-action-serialize`, so rustc merges codegen units the way
a large crate does. `fam/n0` holds named newtypes (`SideMap`, `OracleKindMap`, `FeeRateMapSerde`,
`SetGlobalOracleKindMap`, `UnvalidatedCollection`) whose names were recovered from the node callers. None of
them matched a free FDE.

| Function | FDEs | Extent | Raw-equal |
|---|---:|---:|---:|
| rmp-serde `Serializer::collect_seq` | 26 | 44,424 | 42,376 |
| serde_core `(T0, T1)::serialize` | 22 | 10,288 | 9,714 |
| Total | 48 | 54,712 | 52,090 |

The 48 complete FDEs come from 27 compiled shapes. Codegen-unit counts of 12, 6 and 3 supply 32, 10 and 6 of
them. All differences lie in four-byte relocation fields. No destination is claimed. A match is refused if a
call into one `rmp::encode` function lands on a node window labelled as a different one. The rule exists
because one candidate called `write_uint` where the node calls `write_sint`. No matched function refers to a
first-party panic Location.

Codegen facts the matches depend on:

- The node has two forms of the same container. The joined binary reproduces flattened hosts. Plain hosts
  match only from a small crate that also has flattened hosts (`fam/maps_mixed` in the split binary): their
  landing pads test the buffer capacity with `test rbx, rbx; jle`, and the joined binary emits
  `lea rax, [rbx*2]; test rax, rax; je` there instead.
- A scalar newtype shared by several collections is passed by value (`movzx edx, byte ptr`), so byte values
  need `U8` rather than a reference to `bool`.

Inferences: the records are stand-ins. A match fixes the size and layout of the element, not its node type.
Versions are those vendored in this repository; a match does not show that the target used the same version.
rmp-serde and serde_core are MIT OR Apache-2.0. The probe code is MIT.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-vendored-p20-rmp-containers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_vendored_p20_rmp_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records. It excludes rows registered by
other packets, so later registrations can shrink its output. Build results and the unmatched copies are in
[offline.log](offline.log).

Open: 0x52d9e60 and 18 more container serializers on the same list are unmatched (listed in the log). The
element serializers the node calls (for example `Vault` at 0x4d7e5d0) are first-party and not compared here.
No component gate changes.
