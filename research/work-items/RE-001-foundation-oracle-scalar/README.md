# RE-001 #3906 · Reference oracle scalar map readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ba7c4626f7. Which map and entry readers share the 56-byte
rows built at 0x2da6f50? Static comparison only. Addresses are ELF
virtual addresses and ends are exclusive.

## Observations

| FDE | Compiled role | Caller / call | Raw equal | Equal outside fields | LSDA bytes |
|---|---|---|---:|---:|---:|
| 0x21e6a90–0x21e6c62 | Serde next_entry_seed, MessagePack error | 0x27c1b40 / 0x27c1bfb | 422/466 | 422/422 | 48 |
| 0x21e6e40–0x21e6ffe | Serde next_entry_seed, JSON error | 0x27c36e0 / 0x27c379b | 402/446 | 402/402 | 48 |
| 0x27b5240–0x27b54b2 | StrRead visit_map | 0x2d922e0 / 0x2d92515 | 573/626 | 570/570 | 24 |
| 0x27c1b40–0x27c1da9 | Content visit_map, MessagePack error | 0x1fc2ab0 / 0x1fc2bfd | 562/617 | 561/561 | 28 |
| 0x27c36e0–0x27c393b | Content visit_map, JSON error | 0x1fdf0c0 / 0x1fdf248 | 549/603 | 547/547 | 28 |

0x1e11970 calls the JSON map reader at 0x1e11d15 and 0x1e128ad.
From the visitor, 0x2831210 calls 0x1deb250, which references the
two-name table 0x643ae70 at 0x1deb3bc. Its keys are `usdtUsdcPx`
and `nativePx`. The value seed 0x1dbe040 calls 0x1ecafc0. Its
reference at 0x1ecb594 and the two Content value readers at
0x2100f20 and 0x2062270 all select the same field table at
0x6440168 (m, n, r, k, c). Both Content readers also reference
0x642b818, pointing to the five-element UnvalidatedReferenceOracleConfigChange
descriptor at 0x5e6c37. The [checker](census.py) resolves the table
pointers and lengths. [Raw output](offline.log) includes call and
LEA bytes, all ordered destinations and object hashes.

The two Content visitors cap the initial allocation at 18,724 rows,
floor of 1 MiB divided by 56, at 0x27c1b66 and 0x27c3706. The
StrRead arm starts empty. In JSON, 0x27b52fe takes a byte key,
0x27b5314 compares the value tag with two and 0x27b5295 multiplies
the row index by 56. Cleanup skips non-positive capacities (e.g.
0x27c1cad and 0x27c1cb0). The visitors call the same builder, use
the 13 bytes at 0x5f7454 on duplicate keys and call 0x277b650
on unwind. Both entry readers load the panic Location at 0x642c0d0.
The line and column agree with serde 1.0.229 src/private/de.rs,
1641:21, at the pair count increment. The source path prefix differs.

## Implementation and comparison

The [probe](src/lib.rs) uses the existing [vote model](../RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs)
and [independent map visitor](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs).
The scalar key and config change type are inferred from references
and compiled comparisons. The two Content instantiations take owned
Serde Content, with different error types. Their entry readers were
open in [deployments](../RE-002-node115-deps-wave-deployments/scope.tsv)
and count only as vendored-crates. The [earlier MessagePack map](../RE-001-node115-foundation-json-harness-neighbours/)
at 0x27bf360 reproduces the registered source SHA-256 and 902/968
raw bytes, with no further credit.

Standalone value and vector reads retain related specializations.
Two eight-unit ThinLTO builds agree on all eight map objects and
state unit 12. The six-unit negative build gives 627, 626 and 604
bytes for the three map visitors in table order. The checker refuses
wrong extents. It compares complete FDEs with post-LTO functions,
checks CFI instructions and 176 LSDA bytes, masks only 64 four-byte
PC32, PLT32 or GOTPCREL fields with addend -4, and checks each
target destination including GOT pointees and the unwind import.
Five of five qualify, zero are raw-identical. Totals are 2,508/2,758
raw and 2,502/2,502 outside fields. [census.json](census.json) records
the offsets, symbols, helper results and unwind data. [bodies.bin](bodies.bin)
contains unmodified compiler output.

The same-length FDE scan finds three other matches outside fields.
0x3b74a40 and 0x57b08b0 differ from 0x21e6a90 in key, value,
drop and Location destinations. 0x3b75180 likewise differs from
0x21e6e40. None is counted. For every selected body, a redirected
first edge passes masking alone and fails destination checks.
One-byte shifts, extension, truncation and all 22,064 single-bit
flips fail the combined check.

## Results and limitations

The JSON key and value seeds, both Content key readers, Content
drop, vector drop, key availability and MessagePack duplicate error
bodies agree outside their own fields. The two entry calls also
bind to the specific compiled definitions compared above. Other
helper lengths differ as follows (compiled / target bytes).

| Helper | Lengths |
|---|---:|
| 0x2100f20 Content value | 5,044 / 4,924 |
| 0x2062270 Content value | 3,842 / 3,743 |
| 0x2da6f50 builder | 443 / 449 |
| 0x43bbe90 vector growth | 88 / 100 |
| 0x2e322d0 JSON duplicate error | 110 / 123 |

No recursive helper, allocator, vtable, personality, full data or
final link closure is claimed. No gate change. Next compare the two
Content value instantiations against the previously registered
0x2100f20 and 0x2062270 models to isolate the remaining layout or
inlining differences.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, pyelftools
0.33, GNU binutils and rustc 1.95.0 with cached dependencies. Use
fresh output directories. Neither the probe nor the capture is run.

```sh
set -eu
d=research/work-items/RE-001-foundation-oracle-scalar
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/rows15
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  taskset -c 0-4 cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/rows15/Cargo.toml --target-dir work/rows15a
for i in a c; do taskset -c 0-4 bash "$d/build.sh" work/scalar27$i work/rows15a 8; done
taskset -c 0-4 bash "$d/build.sh" work/scalar27neg work/rows15a 6
python3 -B "$d/census.py" work/scalar27a work/scalar27c work/scalar27neg >work/scalar-replay.log
cmp "$d/offline.log" work/scalar-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27b5240 --stop-address=0x27b54b2 artifacts/node/115/hl-node
```

Use --write on the census command to regenerate census.json and bodies.bin.
Register with `python3 -B "$d/register.py"` before `make catalogue`.
