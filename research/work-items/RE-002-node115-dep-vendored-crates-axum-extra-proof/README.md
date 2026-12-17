# RE-002 #3929 · axum-extra poll boundary on node #115

Linux x86-64 target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `6990db6907c5f0c2f17abdb2401d9f75268feab0`. Static evidence only.

## Observations

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) agree with the
single directory occurrence at file offset 0x43f1ac and supply no version.
The ELF adds a specific call chain. [Offline output](offline.log) records
three decoded .eh_frame ranges, dispatch entries, RELATIVE bindings and both
compiler comparisons. The verifier reads the CIE encoding and actual FDE
PC/range fields and linearly decodes each range. It checks selected CFG edges.

* In the 0x2e3ed10 FDE, 0x2e3f256 supplies vtable 0x6450450 to the call at
  0x2e3f272. The object and table are saved at +0x278/+0x280. Caller state 5
  reloads both and rejoins at 0x2e3f264. The +24 slot points at 0x2cfe100.
* That 738-byte FDE uses +0x128 for dispatch. State 0 installs the inner
  pair at +0x118/+0x120, state 3 reloads it, and both reach 0x2cfe1c5.
  Vtable 0x6453150 selects 0x2e45a40. On first word 0x8000000000000037
  the wrapper forwards that word and stores state 3. The caller compares
  against the same value and stores state 5. This is consistent with Pending.
  The wrapper also has state 1 and unwind state 2 stores.
* Both poll bodies have distinct state 1 and 2 panic edges. They resolve
  to the same two GOT destinations across bodies. Helper labels come from
  [std-float-link](../RE-002-node115-std-float-link/linked-comparison.json)
  and [std-panic-alias-link](../RE-002-node115-std-panic-alias-link/linked-comparison.json).
  The respective location pairs identify with_rejection.rs 121:88 and
  axum/src/json.rs 113:88. Redirecting the first wrapper panic entry to
  the other valid block in a copy of the ELF table fails helper validation.

## Source experiment and limits

[with_rejection.rs](with_rejection.rs) and [LICENSE](LICENSE) are unchanged
MIT files from axum-extra 0.8.0. Download inputs use
`https://static.crates.io/crates/axum-extra/axum-extra-VERSION.crate`.
Extract `axum-extra-VERSION/src/extract/with_rejection.rs` with tar -xOf.
All three tested archives give source SHA-256
`273df4e4d71889bbc533ce4bbdfa7931758df30438fabffa6e0dd9bf0f82dc89`.

| Version | Observed archive SHA-256 |
| --- | --- |
| 0.7.4 | febf23ab04509bd7672e6abe76bd8277af31b679e89fa5ffc6087dc289a448a3 |
| 0.7.7 | a93e433be9382c737320af3924f7d5fc6f89c155cf2bf88949d8f5126fab283f |
| 0.8.0 | 4ab90e7b70bea63a153137162affb6a0bce26b584c24a4c7885509783e2cf30b |

The 0.8.0 manifest requests axum 0.6.13, axum-core 0.3.4 and http 0.2
(semver requirements). The public 0.10.1 archive
`45bf463831f5131b7d3c756525b305d40f1185b688565648a92e1392ca35713d`
instead has a non-generic Request argument with the brace at 120:85.
The older file's FromRequest method has its brace at 121:88. It awaits
the inner extractor and applies ? before wrapping success.

[probe.rs](probe.rs) supplies small stand-in traits, request and extractor
for compiling the unchanged file. The two locked probe builds use rustc
1.95.0 release defaults. Only async-trait differs in the locks. The 0.1.83
macro uses the block brace span for Box::pin, while 0.1.89 uses the async
token span (src/expand.rs). The latter yields 121:5, also observed in an
exploratory 0.1.92 build. The locked comparison reproduces 121:88 only
with 0.1.83. The coordinate distinguishes these builds even though their
two cold blocks have identical instructions.

At 0x2cfe31c..0x2cfe336 compare object +0xd4..+0xee. Exclude four
disp32 fields starting at relative offsets 3, 9, 16 and 22, respectively
PC32, GOTPCREL, PC32, GOTPCREL. Check both source location relocations
and helper symbols separately from the target bindings. All ten remaining
bytes match in both builds. This is common async code. The full probe
closure is 322 bytes versus 738. No registerable whole window or gate.
The evidence supports WithRejection around an Axum JSON extractor.
Exact versions, local edits, private rejection conversion, endpoint, concrete
types, other helper/drop bodies, remaining relocations, flags and whole-ELF
identity stay open. The local locks describe only this experiment.

## Evidence

Run from the repository root with the FDE target materialized, pyelftools,
Capstone 5.0.7 and rustc +1.95.0. For an empty isolated cache, first fetch
the locked public inputs. The verifier itself builds offline under work/.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-axum-extra-proof
export CARGO_HOME="$PWD/work/axcargo"
for m in "$p/Cargo.toml" "$p/control/Cargo.toml"; do
  cargo +1.95.0 fetch --locked --manifest-path "$m"
done
make doctor
make reproduce
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/ax-replay.log
diff -u "$p/offline.log" work/ax-replay.log
make verify
git diff --cached --check
```
