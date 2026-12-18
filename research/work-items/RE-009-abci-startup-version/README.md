# RE-009 #3923 · ABCI startup hardfork check at 0x595aff0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `34abd96e438e288ffca2996d314caed21b93f667`.
Does the [startup handoff](../RE-009-node115-part-abci-01-proof/README.md)
reproduce the complete version check, including the lifetimes of the path
and the signed metadata, and where does the expected word come from?

## Evidence

All coordinates are linked ELF VAs. The first row is the sole proposed
ABCI window. The next two are helper checks with zero new credit.
All three are complete FDEs compared with complete Rust STT_FUNC sections.
No body is raw-equal. All match outside the object relocations.

| FDE | Role | Raw equal | Outside fields | Fields | LSDA sites |
| --- | --- | ---: | ---: | ---: | ---: |
| [0x595aff0,0x595b1a0) | Startup check | 385/432 | 376/376 | 14 | 6 |
| [0x5966e00,0x5966e3a) | Build diagnostic | 47/58 | 46/46 | 3 | 0 |
| [0x5955f30,0x5955fdd) | Upload drop | 151/173 | 145/145 | 7 | 2 |

The startup calls at 0x2af07ba and 0x2cbc535 both load a state word from
+0x18 and a selector byte from +0x22 and call through 0x64e7468. The
check uses the cache path helper at 0x59429e0 with the 13-byte key
`node_metadata` and passes the resulting string slice to 0x50db530.
It frees the owned path before testing the returned capacity niche
against 1 << 63. On the error edge R14 already holds the payload and
no resolver runs. On success 120 bytes move to the metadata slot.

This connects the [NodeMetadata reader](../RE-008-i3916-indexed-node-metadata/README.md)
to the startup path. Its success arm checks tag 2 at 0x57c39a5 and
copies the qword at payload +0x20 to result +0x30 at 0x57c39b4.
The index goes to +8. The [artifact types](../RE-008-alt-state-type-decoders/harness/artifacts/l/src/lib.rs)
suggest an index and a NodeMetadata containing a 32-byte hash and u64 hv.
The probe checks the offsets of both the metadata and hv at compile time.
The field names are inferred. The reader already belongs to node-runtime.

The resolver at 0x50d9c50 saves RCX and R8 separately. At 0x50d9f55
it passes rsp+0x50 as the result area to 0x57c3920. Tag one takes an
error edge. On success the qword at rsp+0x80 moves via rsp+0x48
to result +0x30 at 0x50d9fc4. RCX was zero at this call site, so
0x50d9f96 skips the extra R8 comparison. The caller reads this word
at 0x595b0fa. Equality returns zero after dropping the metadata.
On mismatch the template at 0x431d79 prints state first, expected
second, using the same unsigned formatter through 0x64e0a98. The
resolver error and mismatch paths both reach the same drop at 0x595b151.
The unwind copy calls that destructor at 0x595b170.

## Implementation and comparison

[check.rs](check.rs) implements the caller and the two paths of the
diagnostic helper. The probe uses the ordered JSON Value and the
two 72-byte-stride vectors described by the [alternate state type
work](../RE-008-alt-state-type-decoders/harness/state/l/src/fam.rs).
The Value is at +48 and drops first. A local cache load helper limits
the lifetime of the path. An earlier probe with a separate read result
local used a 0x140-byte frame and measured 426 bytes. The inlined helper
restores the native 0x100-byte frame. Address-taken functions keep their
argument conventions in this small build.

[verify.py](verify.py) rebuilds twice and compares bytes, relocation
records, symbols, bindings and unwind records. It finds one matching
432-byte FDE in [0x4303b90,0x6400000). [census.json](census.json)
records raw differences, all PC32, PLT32 and GOTPCREL fields (four
bytes each), the referenced sections, effective VAs and GOT destinations.
Every field must agree with a decoded operand and its designated
referent. The verifier compares CIE, CFA, LSDA, types and filters after
mapping the Rust personality symbol to 0x5cad7b0. [bodies.bin](bodies.bin)
contains unmodified compiler output. [offline.log](offline.log) retains
the build results, resolver instructions and negative controls.

The inverted comparison and present zero argument fail code comparison.
Changing the key or the diagnostic leaves the code comparison intact but
fails the separate literal checks. Flipping one bit at every byte of
each target body fails the code comparison or the checked placement.
The separate startup test covers both failure edges and equality at zero
and u64::MAX, plus mismatches in both directions.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, rustc 1.95.0 and LLVM 22.1.2. The script uses the locked
state-writer probe for anyhow 1.0.86 and tikv-jemallocator 0.6.0 and the
alternate state harness for serde_json 1.0.154 with preserve_order.
Cargo runs offline with four jobs. Rustc builds a PIE staticlib with
edition 2024, opt-level 3, overflow checks, ThinLTO and one codegen unit.
Only the independently authored test runs. The probe and captures never run.

```sh
d=research/work-items/RE-009-abci-startup-version
rustfmt +1.95.0 --edition 2024 --check "$d/check.rs"
python3 -u "$d/verify.py" >work/startup-version.log
cmp work/startup-version.log "$d/offline.log"
cargo +1.95.0 test --locked --offline -j4 --manifest-path src/node115-abci/Cargo.toml --test startup_hardfork
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

For first registration on a tree without this row run
`bash "$d/register.sh"`, `make catalogue` and `make verify catalogue-check`.

## Results and limitations

The ABCI allocation follows the [mapped inventory](../RE-009-node115-abci-mapped-inventory/inventory.tsv)
and the state compatibility check in [state.rs](../../../src/node115-abci/src/state.rs).
The only native Location points to the inlined foundation cache operation,
`base/src/data_cache.rs:97:9` at 0x64b6778. The probe's corresponding
Location differs at `check.rs:76:35`. Both are verified independently.
Source module ownership remains inferred. The diagnostic is shared and
the upload drop is already registered by foundation. No twin credit.

The path builder, metadata reader and resolver are external boundaries
with six-byte forwarding bodies versus 350, 1022 and 1154 target bytes.
The resolver argument is consistent with an absent optional word. The
selector type and signature contents remain unresolved.
The nested JSON drop measures 377 versus 273 bytes. The two anyhow
constructors measure 100 versus 110 and 51 versus 51 bytes respectively.
These edges, ultimate data and vtable identity, final linkage and other
component extents remain open. No gate change. Next compare the full
resolver at 0x50d9c50, including the index mismatch diagnostic.
