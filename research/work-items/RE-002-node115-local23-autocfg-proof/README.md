# RE-002 #3929 · Can the #115 Decimal conversion identify autocfg?

Foundation / vendored-crates, Linux x86-64 #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested checkout `3ec973d625a1aced38545d4d46000651ed099323`. Static, non-UI.
The only additions are this report, verify.py, offline.log and MANIFEST.sha256.

## Result for the coordinator

The existing 669-byte `node115-ovf-vendor-5c44b40` cannot select any one
of the three local autocfg pins or even the result of the total_cmp probe.
It does discriminate between two floating-point implementations under
the tested build. **Keeping rust_decimal defaults off and enabling std
only through num-traits reproduces the registered object.** Disabling
both std features changes the object by 169 bytes in length and replaces
two native helper references with a remainder path. No new byte extent,
registration or gate is proposed. Retain the feature ambiguity on this row.

## Observed source and build edges

The three patch paths and lock entries point to autocfg 1.5.0 in
src/node115-fees/indexed-credit, 1.5.1 in src/node-runtime and 1.5.2 in
src/node115-l1-block-number-precompile. All share
src/node-runtime/vendor/num-traits-0.2.19. Its build.rs uses autocfg to
test `1f64.total_cmp(&2f64)`. The cfg switches the TotalOrder implementation
in src/float.rs at 2305–2312. Each actual build script emitted the same
three directives. The log records input digests, upstream VCS metadata
and package checksum claims. All listed files in the four Cargo checksum
manifests verified. This checks local consistency only. No independent
archive authentication or production fork identity is claimed.

* The indexed-credit Linux reverse tree reaches the probe via chrono.
  The precompile default reverse tree is empty despite the lock entry.
  Running `cargo +1.95.0 tree --manifest-path src/node-runtime/Cargo.toml --locked --offline -i autocfg`
  separately failed because Cargo wanted to update that lock. It was left intact.
* The active src/hl-node locked Linux graph resolves autocfg 1.5.1 as a
  build dependency. Its rmp 0.8.15 std feature enables num-traits/std.
  action-dispatch selects rust_decimal 1.36.0 with no features, which
  requests num-traits/i128. See src/action-dispatch/src/accounts.rs
  decimal_f64 for the actual ToPrimitive call. The node graph uses
  arrayvec 0.7.9. Rust_decimal is MIT, the other replay libraries offer
  MIT or Apache-2.0. No imported sources changed.
* In rust_decimal/src/decimal.rs, disabling std brings FloatCore into
  scope. ToPrimitive::to_f64 uses powi and round for a nonzero fraction.
  The num-traits f64 FloatCore implementation forwards both to inherent
  methods with std (float.rs 897–906). Without either std feature or
  libm, the defaults at 385 and 728 supply arithmetic implementations.

## Controlled comparison

The first row uses the active feature set. Other pins substitute only
the build dependency in the same experiment. They do not describe the
fee or precompile binaries. The suppressed cfg is a manual control.
Decimal std also enables arrayvec/std as required by the manifest.

| autocfg | has_total_cmp | num-traits std | Decimal std | bytes | object result |
|---|---|---|---|---:|---|
| 1.5.1 | yes | yes | no | 669 | exact fixture |
| 1.5.0, 1.5.2 | yes | yes | no | 669 each | exact fixture |
| 1.5.1 | suppressed | yes | no | 669 | exact fixture |
| 1.5.1 | yes | no | no | 838 | 14 RELA, fmod at +677 |
| 1.5.1 | yes | no | yes | 669 | exact fixture |
| 1.5.1 | yes | yes | yes | 669 | exact fixture |

The matching builds have identical section bytes and relocation semantics.
The fallback lacks both __powidf2 and round. The log contains both unique
sections in hex and all relocation tuples (2 PC32, 9 GOTPCREL, addend -4).
A preliminary single-codegen-unit build with num-traits/std gave 669
bytes but SHA-256 `8c3f37b2071b8778ca84187f58fe582dedde47aa5c761835869579101d13fdec`,
different from the fixture. The matrix fixes 16 units throughout.

## Observed target checks

The vendor inventory and build provenance agree with the ELF digest,
the unversioned rust_decimal directory and nine source paths in the
inventory. Neither autocfg nor num-traits occurs literally in the ELF.
The empty seed catalogue adds no identity evidence.

The vote reader at 0x421e630 calls 0x43099f0 then reaches the converter
at 0x421e692 via RELATIVE slot 0x64e4e68. Both FDE records are decoded
from .eh_frame at indexed offsets. Capstone follows direct branches
and fallthrough assuming returning calls. All ten fields are on reachable
instructions. At +650 Capstone 5.0.7 reports disp_size 2 for the prefixed
xorpd. The verifier checks displacement start and instruction end against
the four-byte ELF relocation and compares the full signed value.

The prior RE-002-node115-dep-compiler-builtins-conversions-proof established
placement with a std build. RE-010-i3912-vote-global-parse-number identified
the caller. This replay uses their peer choices, checks the helper bodies
against catalogue hashes, inverts GOT RELATIVE entries and reads constant
references in the compaction scorer and round. The core Location is selected
by canonical compiler path, line and column from the object. Helper labels
depend on prior attribution. Each field must equal destination + addend
minus field VA. No rewriting or residual masks. The source shard and target
hashes, all 32 raw difference offsets, 629 equal nonfield bytes and ten
predictions are checked. Independent bit flips at +0 and +603 must fail.

These constraints leave the production Cargo graph, exact release flags,
other versions, libm builds and private changes open. A stronger discriminator
would require a separate identified caller of the cfg-selected TotalOrder
implementation. No direct native autocfg window is inferred.

## Offline replay from the repository root

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU ar 2.42,
Cargo and rustc +1.95.0 on x86_64-unknown-linux-gnu. Direct serial rustc
rlibs use -O -Coverflow-checks=yes -Ccodegen-units=16. Only the licensed
build scripts run. The verifier uses temporary work/ output. Baseline
make doctor passed. The first make verify timed out during packet checks,
then passed on rerun (17,404 manifests, 138,007 entries). Full integration
testing remains with the reviewer.

```sh
set -e
P=research/work-items/RE-002-node115-local23-autocfg-proof
python3 "$P/verify.py" > work/local23-autocfg.log
cmp "$P/offline.log" work/local23-autocfg.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
