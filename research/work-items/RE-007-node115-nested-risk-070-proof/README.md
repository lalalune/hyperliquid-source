# RE-007 #3916 · Later-row quantity conversion in the #115 notional collector

Tested base `b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e`. Linux x86-64 node
#115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs. No captured execution.

## Question and scope

Can a separately compiled loop using the dependency-free child at
`src/node115-risk-ntl-share/qtys/Cargo.toml` predict the later-row constants
and instructions inside 0x3db8470? RE-007-node115-notional-collector already
models the loop with a different arithmetic crate. RE-007-node115-part-risk-04-proof
uses the collector as a peer for placing the registered first-row share body
(496/548 raw). This check takes no addresses from that peer proof or share.
The catalogue at the tested base has zero overlaps with the collector among
131233 windows and 56 extent mismatches. The seed list is empty.

Changes are confined to probe.rs, verify.py, their offline evidence, this
record and the manifest. The Rust probe takes already checked products,
sizes, total and scale references, then accumulates and saves two result
words. It calls the actual child conversion. The size predicate, black-box
alert and Vec are harness choices. The input adapter assumes discriminant
zero. No production iterator, diagnostic implementation or full row ABI
is claimed. The child itself is a reconstruction stand-in. The verifier
compiles its library root directly with the manifest edition and uses a
separate ThinLTO binary crate. Neither executable is run.

## Observed binding

The indexed .eh_frame records decode to 0x3db8470..0x3db8983 and
0x44dcf80..0x44dd1a4. Both decode fully with local jump targets on
instruction boundaries. The former calls the latter at 0x3db8525.
Later, size and discriminant tests precede signed product R14. The
zero-total branch at 0x3db870a skips the ratio. The 80 consecutive bytes
at 0x3db8710..0x3db8760 compute unsigned magnitude, expand two integers
through SIMD lanes and divide. Scale comes through [rsp+0xa0]. The product
of scale and ratio in XMM0 enters the finite test. R15 holds the sign-clearing
mask and positive saturation value through CMOVA, assuming the usual
callee-saved ABI. CMOVNP then selects the converted value in R15 for both
subtractions. The target compares twice and reloads both clamp limits
in the out-of-range block. Its final comparison uses the predecessor of
positive 2^63, distinct from the upper clamp limit.

The five distinct object constants each have exactly one complete byte
occurrence in target .rodata. Their addresses independently predict seven
R_X86_64_PC32 fields, including both lower and both upper limit uses.
For each mapped instruction run the verifier compares S + A - P as signed
little-endian i32 at the field VA P, with A from ELF RELA. It never writes
machine code. No target operand supplies S. All other bytes compare directly.
offline.log lists every selected object excerpt in hex and every convert
relocation. The three compiled threshold references correspond to split
cast paths, of which only one is compared to the merged target site.
All four PLT32 calls are outside these runs (eligible, grow_one and two
alert calls). There is no helper call inside a compared run.

| Target half-open interval | Raw equal | With predicted fields |
| --- | ---: | ---: |
| 0x3db8710..0x3db8760 | 72/80 | 80/80 |
| 0x3db8770..0x3db8779 | 9/9 | 9/9 |
| 0x3db877c..0x3db878d | 17/17 | 17/17 |
| 0x3db878f..0x3db879b | 8/12 | 12/12 |
| 0x3db879d..0x3db87a5 | 4/8 | 8/8 |
| 0x3db87a7..0x3db87ab | 4/4 | 4/4 |
| 0x3db87b4..0x3db87cc | 16/24 | 24/24 |
| 0x3db87d1..0x3db87d9 | 4/8 | 8/8 |
| 0x3db87dd..0x3db87e1 | 4/4 | 4/4 |

## Inference and limits

These manually aligned runs support the same finite clamp and signed cast
in the later-row path. The 138/166 raw agreement leaves 28 differing bytes,
all predicted. The 53 remaining bytes within 0x3db8710..0x3db87eb are
target context only. Register allocation, scale loads, branch layout and
conditional moves differ. Early in-place probes also
failed to reproduce the full loop (an rlib-only caller retained an indirect
conversion call). No new full-FDE registration, ownership or gate requested.
Coordinator candidate for partial comparison only, especially the 80-byte
ratio and 24-byte clamp runs. No claim about economic units, unwind
equivalence or overflow sink identity.

## Replay from repository root

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-nested-risk-070-proof
rustfmt +1.95.0 --check "$p/probe.rs"
CARGO_TARGET_DIR=$PWD/work/n070/cargo cargo +1.95.0 test --offline --locked --release -j2 --manifest-path src/node115-risk-ntl-share/qtys/Cargo.toml
python3 "$p/verify.py" >work/n070-replay.log
diff -u "$p/offline.log" work/n070-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Preflight doctor and verify succeeded before the packet (39 imported files,
16068 manifests). tests.log captures the child test lines, including
nonfinite, extreme and fractional inputs. The Python replay rejects a
low-bit inversion at each of 166 target bytes individually, then a valid
JA to JBE inversion outside those runs. It checks corrupted in-memory
copies after authentication so rejection does not rely on the file digest.
