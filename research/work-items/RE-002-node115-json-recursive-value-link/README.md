# RE-002 · Recursive JSON Value deserialization

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Complete two [Wave 5](../RE-002-node115-thinlto-wave5-census/)
serde_json 1.0.154 deserializers using the w5_serde_http probe.
Retain the original compiler symbols, slices, relocation geometry
and registry IDs. Verify all 40 fields accepted in the independent
[external slot placement](../RE-002-node115-thinlto-external-slots-link/).

| FDE start | Compiler | Prior placement | Linked |
| --- | ---: | ---: | ---: |
| 0x1d786d0 | 2,542 | 2,622 | 2,734 |
| 0x525aa20 | 2,552 | 2,632 | 2,734 |
| Total | 5,094 | 5,254 | 5,468 |

## Placement

Exclude both functions before selecting any destination. The
[comparison](linked-comparison.json) preserves 27 external witnesses,
the prior comparisons and both 132-byte case tables. Witnesses and
data receive no new byte credit.

* Resolve growth with the [linked RawVec helper](../RE-002-node115-vecdeque-growth-link/).
  Check the [string parser](../RE-002-node115-serde-json-reserve-link/) and
  [invalid_type helper](../RE-002-node115-json-error-tables-link/) by
  unique complete matches. Require their use by the sole 775-byte
  lookahead in the preceding 8 KiB. Rebuild its entire compiler form.
  Follow its pair of integer calls and its error and position methods.
* Require both the 179-byte end_map and 256-byte end_seq methods to
  reference that peek_error three times. Match both methods and the
  303-byte sequence lookahead against rebuilt code and shared read.rs
  line 570 column 9. Wave 5 emits line 597 column 9. Locate the pair of
  adjacent de.rs depth records at lines 1434 and 1445, column 17,
  within 512 bytes of read.rs. Their line numbers match the probe.
* Check that the separate map lookahead uses the same peek_error and
  overflow pair. The 2,242-byte visitor at 0x2742530 and the 1,861-byte
  visitor at 0x4e2f950 each call the corresponding map lookahead, error
  helper, a string reader and the measured deserializer twice.
* A shared ErrorCode drop identifies the Result cleanup. Follow its
  tail call to the local Value destructor and verify both calls there
  to a single external Value destructor. The 192-byte vector cleanup
  shares both calls and is unique within 1 MiB. Preserve all vector
  candidates. Check the compiler bodies of the ErrorCode, Result and
  vector cleanups. The local Value drop in this probe is 529 bytes,
  compared with 417 in the target. Its call edges are used here.
* Resolve each case table by trying every four-byte aligned position
  in .rodata. Require all 33 source relocations to point into the
  same compiler section. The ELF placement formula for word `p` is
  `function + addend - table - p`. Each table has one placement.
  Shifting either one by four bytes in either direction fails.

## Checks

All **5,468 bytes** agree without masks after 54 PLT32, 38 GOTPCREL
and 12 PC32 placements. Both linked CIE and FDE comparisons and both
128-byte exception tables pass. One-byte start shifts fail for both
functions. Flipping one bit per compiler byte fails comparison or
invalidates an operand. Moving every destination by eight in turn
gives 106 differences in 104 tests. All 1,900 alternative bindings
fail with 6,244 byte differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0, the Wave 5 cache and the
OpenSSL headers in the [external slots recipe](../RE-002-node115-thinlto-external-slots-link/).

```sh
set -e
p=research/work-items/RE-002-node115-json-recursive-value-link
export OPENSSL_DIR="$PWD/work/w4/openssl59/usr" CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the previous probe objects
with a separate clean build. Neither probe nor node was executed.
The original crate revision, external visitor implementations,
remaining linked data and whole-ELF equivalence stay open.
