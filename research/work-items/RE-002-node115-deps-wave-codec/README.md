# RE-002 #3929 · Serde JSON and MessagePack codecs in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation. All credit is `vendored-crates`.
Question: which unregistered functions are plain Serde codec code for
generic containers, and what build setup reproduces them?

## Evidence

`src/encode.rs` and `src/decode.rs` send the same generic records, enums and
containers (`src/types.rs`) through serde_json and rmp-serde. Each is one
binary crate, so library generics are called directly, as in the target.

`RawVecInner::reserve::do_reserve_and_handle` matters for the writers. At ELF
VA 0x2612919 the target passes it constant length, alignment and element
size (`edx`, `ecx`, `r8d` = 1). When every vector in the probe's reach holds
bytes, LLVM removes the last two arguments and the calling bodies get
shorter. `encode.rs` therefore also grows vectors of six other element sizes
from separate modules and passes its values by opaque reference. These two
changes were made together and not tested apart. Before them no probe body
agreed with 0x2612810 (345 bytes); afterwards one agrees outside its
relocations. That function is already registered by
`RE-010-alt-action-serializers`, so it is not claimed here. Four
`Content::serialize` bodies of 3,151, 3,429, 599 and 519 bytes, seven FDEs,
also matched only after the changes.

| Crate | Kind | FDEs | Extent | Raw-equal |
|---|---|---:|---:|---:|
| serde 1.0.229 | methods | 95 | 24,448 | 21,591 |
| serde 1.0.229 | drop glue | 9 | 6,210 | 5,663 |
| serde_core 1.0.229 | methods | 69 | 11,289 | 10,764 |
| serde_core 1.0.229 | drop glue | 8 | 584 | 466 |
| rmp-serde 1.3.0 | methods | 105 | 12,693 | 11,499 |
| rmp-serde 1.3.0 | drop glue for errors and results | 115 | 8,290 | 6,644 |
| serde_json 1.0.154 | methods | 12 | 2,739 | 2,486 |
| serde_json 1.0.154 | drop glue for errors and results | 7 | 881 | 738 |
| Total | | 420 | 67,134 | 59,851 |

The 420 complete FDEs come from 74 compiled shapes: 386 use the build with 16
codegen units and 34 the build with one. All differences lie in four-byte
relocation fields, which stay masked. No destination is claimed. Candidate
selection rejected 170 matches whose symbols belong to probe types, plain
sysroot glue or `rmp`. No matched function refers to a first-party panic
Location. When one body matched under two relocation shapes, the shape with
more equal bytes was kept (3 cases).

Inferences: the payload types are stand-ins. A match fixes the size, niche
and error type of an instantiation, not the node type or its caller.
Versions are those of the vendored tree. A match does not show that the
target used the same version. The tree has rmp 0.8.15 where the target
records 0.8.14, so `rmp` functions such as `write_ext_meta` are not credited.
Crates are MIT OR Apache-2.0 (serde, serde_core, serde_json) and MIT
(rmp-serde). The allocator adapter is the MIT probe of the BTreeMap census.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-codec
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_codec_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean builds to select identical records.
It excludes rows registered by other packets, so later registrations can
shrink its output. Build results are in [offline.log](offline.log).

Open: relocation destinations; 0x2613620 (529 bytes, 43 copies), which tests
the result of `finish_grow` as a dword where the probe tests a byte; and
0x211e860 (666 bytes, 69 copies), which calls `deserialize_string` out of
line. No component gate changes.
