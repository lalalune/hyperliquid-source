# RE-002 #3929 · Alloy type codecs in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation. All credit is `vendored-crates`.
Question: which unregistered functions are the Serde codecs of public Alloy
types, and which build setup reproduces them?

## Evidence

Large unregistered functions compare field names such as `storageKeys`,
`yParity` and `validatorIndex`. `src/` sends Alloy's own types through
rmp-serde and serde_json. Four properties of the target decide whether a
body matches:

| Target observation | Probe setting |
|---|---|
| 0x1952500 calls `rmp_serde::decode::any_num`, an `inline(never)` generic, through the GOT | codecs live in a library crate |
| 0x1f2b1c0 tests a flag at offset 0x48 before the depth counter at 0x49 | serde_json `unbounded_depth` (and `raw_value`) |
| 0x1952500 passes `allow_bytes` = 1 to 0x19ccaf0, `any_inner` for ignored values; visitors outside the rmp region call it too | `src/tail.rs`, a hand-written visitor in its own module |
| 0x1be6a00 and 0x1f49800 compare the Withdrawal field names inline | one reader per format, so each matcher has one caller |

Each row was found by changing the probe and comparing again. With all
readers in one build, the Withdrawal body was 6,270 bytes and called the
matcher; with MessagePack slices only, it has the target's 6,411 bytes.

| Crate | Kind | FDEs | Extent | Raw-equal |
|---|---|---:|---:|---:|
| rmp-serde 1.3.0 | methods | 158 | 160,269 | 150,490 |
| serde_core 1.0.229 | methods | 232 | 55,875 | 50,912 |
| alloy-primitives 1.7.3 | methods | 45 | 29,754 | 28,073 |
| serde_json 1.0.157 | methods | 29 | 23,799 | 21,590 |
| alloy-consensus 2.1.1 | methods | 24 | 21,831 | 20,182 |
| alloy-eips 2.1.1 | methods | 14 | 10,610 | 9,811 |
| alloy-eip2930 0.2.4 | methods | 9 | 4,536 | 4,269 |
| serde 1.0.229 | methods | 5 | 2,679 | 2,460 |
| rmp 0.8.14 | methods | 1 | 1,966 | 1,930 |
| alloy-serde 2.6.1 | methods | 8 | 1,718 | 1,645 |
| ruint 1.21.1 | methods | 14 | 1,676 | 1,414 |
| Alloy crates | drop glue | 108 | 11,839 | 10,017 |
| Total | | 647 | 326,552 | 302,793 |

The 647 complete FDEs come from 276 compiled shapes. All differences lie in
four-byte relocation fields, which stay masked. No destination is claimed.
Candidate selection rejected 71 matches whose symbols belong to the probe,
std or plain sysroot glue. No matched function refers to a first-party panic
Location.

Inferences: a match fixes the code of an instantiation, not its caller. The
same body can come from several types with one layout. Versions are those of
the vendored trees; a match does not show that the target used the same
version. Replacing the checked integer conversion of alloy-serde 2.6.1 by an
infallible one did not change the comparison for the bodies below, so this
packet cannot tell those forms apart. Several vendored manifests have
unused optional dependencies removed; see
[the storage locks packet](../RE-009-node115-storage-offline-locks/).
Alloy, serde, serde_core and serde_json are MIT OR Apache-2.0. ruint, rmp and
rmp-serde are MIT. The allocator adapter is the MIT probe of the BTreeMap
census.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No registry cache is
needed and no captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-alloy-serde
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_alloy_serde_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records.
It excludes rows registered by other packets, so later registrations can
shrink its output. Build results are in [offline.log](offline.log).

Open: relocation destinations, and the larger bodies. The header decoders
(0x1a9ef20, 19,719 bytes; 0x1e7a3e0, 18,263) and transaction decoders
(0x19db850, 0x1939560, 0x1b80670, 0x1bf4160, 0x1b11530) do not match. For
0x19db850, TxLegacy, the probe makes the same 75 calls but is 8,147 bytes
instead of 7,643: the target copies whole values where the probe moves
fields. No component gate changes.
