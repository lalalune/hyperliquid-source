# RE-001 #3929 · Switch inputs from six more Rust builds

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Discovery base 2d01f0f872. Which additional complete .rodata switch
inputs have a registered consumer and independently reproducible PC32
cells? The [equal ranges](../RE-002-node115-data-objects/README.md)
supply candidate addresses and build numbers only.

## Observations

The [replay](switches.py) verifies 45,996 bytes in 410 disjoint input
sections from 410 complete FDEs, with no data masks. Foundation accounts
for 40,356 bytes. The other consumers belong to action-wire, constants,
dex-registry, info-api and orderbook. The data shards follow each
registered consumer's component and dependency.

| Build | Sections | Bytes | Example input | Consumer |
| --- | ---: | ---: | --- | --- |
| 21 requests | 153 | 16964 | 0x5e335c | 0x2198050 |
| 19 content | 64 | 10268 | 0x53f15c | 0x1a7e1a0 |
| 20 operations | 73 | 5320 | 0x7be780 | 0x3ee7940 |
| 10 HTTP | 101 | 11048 | 0x618934 | 0x2e50150 |
| 18 constants | 9 | 1388 | 0x481928 | 0x1773070 |
| 26 any_num | 10 | 1008 | 0x76edf8 | 0x33de700 |

All data VAs equal file offsets. The [records](records.json) retain
unlinked function hashes, symbols, sizes and the instruction offset,
subtable offset and encoding of each LEA. Use the earlier [switch
placement](../RE-001-node115-rust-switch-rodata/replay.py) to compare
the function outside its explicit four-byte relocations. Each referenced
base must imply the same section start. Compute each cell using the
placed code symbol plus the input addend minus the cell VA. Verify signed
destinations against both Capstone and GNU objdump instruction starts.
The [linked data](linked.bin) follow increasing VA order.

There are 650 LEAs, 647 bases and 11,499 cells. Using only the first
base misdirects 3,801 cells, including 2,231 that miss instruction starts.
At 0x6193dc StandardHeader::from_bytes uses seven bases. The LEA at
consumer offset 339 selects byte 424, before the LEA at offset 2181
selects byte 136. Sort by table offset when interpreting entries.
At 0x481928 the two halves of AwsName deserialization have 79 cells
each. The second half needs its own base at offset 316. Without it,
75 entries miss instruction boundaries.

The any_inner sections at 0x53f15c, 0x695eb4 and 0x80f614 share the
same unlinked consumer hash. Substituting the first linked table at
either other VA fails all 243 cells. Both four-byte shifts fail for
every section. Independent single-bit changes at the first, middle and
last positions identify only the changed offsets.

## Reproduce

From the repository root on Linux x86-64 with rustc/cargo 1.95.0
(59807616e), Python 3.12.3, Capstone 5.0.7 and GNU binutils 2.42.
The [build script](build.sh) fetches locked dependencies and builds
the repository harnesses offline with saved objects. Neither the
captured binary nor harness executables run. Upstream licenses apply.

```sh
p=research/work-items/RE-001-node115-rust-vendor-switch-rodata
for out in work/switch-a work/switch-b; do
  bash "$p/build.sh" "$out"
  python3 -B "$p/switches.py" "$out" > "$out/result"
  cmp "$p/offline.log" "$out/result"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

Use --discover --register and make catalogue for initial registration.
Default replay selects just the admitted addresses. The [log](offline.log)
covers data only. External call targets, unmatched consumers, helpers,
TLS accesses and unwind identity remain open. No gate changes.
