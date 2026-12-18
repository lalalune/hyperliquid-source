# RE-002 #11364 · Detecting padding in unwind records

The comparison covers Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input is the [bulk ledger](../RE-002-node115-unwind-comparison/results.tsv)
at `b157bfe957819a360cfd3322ccc81a57b3fc6d10`. This is build-provenance
evidence for foundation. There are no registry or acceptance changes.

## Current observations

All 302 rows labelled `padding` differ in their compared unwind records by
one group of four trailing `DW_CFA_nop` bytes. The node carries the extra
bytes in **50** rows and the selected compiler candidate in **252**.
[Replay](padding_positions.py) authenticates the node and checks the bulk
ledger SHA-256. For each selected row, it tries the opposite padding state
of the parsed node record and requires the resulting identifier to equal
the recorded candidate identifier. The ledger uses the first 16 hexadecimal
digits of SHA-256 over its compared fields. This test checks a hypothesis
about a record. It cannot produce an independent compiler object.

There are 114 distinct record identifiers and 116 distinct combinations of
harness, symbol and identifier. In particular, 125 addresses share one
19-literal-byte candidate for `tracing_core::field::DebugValue<T>::record`
(harness 129, symbol 118, identifier `5edc7397d5ca0eb0`). These rows cannot
establish 125 unique source instances.

### Direct object checks

Five selected candidates were compiled afresh. Four more were recovered in
each of two retained, separately compiled `thinlto_sv1` roots. The
[rebuilds](rebuilds.json) and [retained-object checks](sv1.json) record
the actual symbol, object and body hashes, unmodified byte counts, relocation
fields, unwind record identifier, FDE position, section offset and sizes.
The code check requires identical bytes outside recorded fields and tests
any relaxable instruction against allowed rewrites. No reference was filled
from the target. Of 5,219 code bytes, 4,869 match directly and all 4,843
outside the comparison fields agree. The other 293 rows have only the ledger check in this packet.

| Node VA | Harness | Extra bytes | Compiler FDE | Section offset | Compiler CFA bytes |
| --- | ---: | --- | ---: | ---: | ---: |
| 0x15472b0 | 349 | rebuild | 1/1 | 24 | 16 |
| 0x38fd270 | 674 | rebuild | 27/27 | 764 | 36 |
| 0x3d19870 | 741 | rebuild | 1/1 | 24 | 48 |
| 0x36e1b90 | 746 | rebuild | 3/3 | 64 | 8 |
| 0x16a21e0 | 39 | node | 172/329 | 4732 | 68 |
| 0x4747870 | 118 | node | 222/224 | 9000 | 40 |
| 0x47523a0 | 118 | node | 46/53 | 2756 | 68 |
| 0x5c45d60 | 118 | rebuild | 3/3 | 152 | 72 |
| 0x5cbccb0 | 118 | rebuild | 19/19 | 1324 | 52 |

All six marked compiler FDEs are final and end at eight-byte alignment.
The three unmarked compiler FDEs here occur earlier in their objects.
The Rust 1.95.0 sysroot census independently counts 326 objects and
3,595 FDEs, including 215 marked final records and zero marked earlier
records. This supports the final-record inference for this compiler.

## Historical counterexample

The original [149 rows](prior.tsv), [summary](prior-summary.json) and
[rebuilds](prior-rebuilds.json) are preserved byte for byte from
`314a354bd042426eed48756a66c2e5f99fa311b5`, using the bulk ledger at
`467c448364caed6c41c5477f76e71466a83b009b`. The earlier packet failed
`results.tsv drift` on the updated ledger. Rechecking all 149 historical
candidates gives 70 node-padded and 79 rebuild-padded. Of those rows, 46
retain the same selected record and 103 now select equal records. Another
256 rows newly enter the padding set. Harness and symbol numbers are local
to each ledger.

At 0x5cf0700 the earlier compiler candidate was FDE 25 of 25 with a
64-byte CFA tail and no extra bytes. It ended at section offset
`1384 + 16 + 64 = 1464`, divisible by eight. The node tail has 68 bytes.
Thus an unmarked FDE can still be final. Linked node VAs cannot establish
the original input section offsets. The earlier harness 40 misses at
0x47510a0 and 0x5cae530 remain missing observations in that build.
All three now select equal records in the bulk ledger, so none counts
toward the 302 current rows.

## Offline replay

Use Linux x86-64 with rustc and cargo 1.95.0 and cached locked dependencies.
The captured node and probe executables stay unexecuted. The small Cargo
build runs in a temporary directory with networking disabled and the final
linker set to `/usr/bin/true`.

```sh
set -eu
p=research/work-items/RE-002-i11364-padding-positions
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/padding_positions.py" --check
python3 -B "$p/controls.py" -v
CARGO_NET_OFFLINE=true python3 -B "$p/padding_positions.py" --rebuild --check
python3 -B research/work-items/RE-002-node115-unwind-comparison/compare.py --header --check
python3 -B -m unittest tests.test_unwind_comparison_115 -v
```

To reproduce the additional four checks, use the retained target
directory of the following harness build as the `--sv1` argument.
The `--report` switch rewrites generated observations and the current
summary. Leave it off to require exact agreement with retained files.

```sh
set -eu
p=research/work-items/RE-002-i11364-padding-positions
h=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
mkdir -p work
build=$(mktemp -d "$PWD/work/padding-sv1.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/padding_positions.py" --sv1 "$build" --check
```

[Offline output](offline.log) includes the negative controls. Neither
whole-ELF identity nor call-target identity follows from these results.
The 13 bulk call-site differences remain outside this comparison.
