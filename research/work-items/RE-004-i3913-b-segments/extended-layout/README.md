# RE-004 #3913 · Extended segmented volume in a locked Rust probe

Component fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision `e3edefce1c4c358558bbd57f8004fef67896fe69`. MIT.
Static analysis and offline Rust tests only. The historical compact build remains unreproduced here.

## Evidence

The previous [compact implementation](../README.md) only invoked the 116-word
gap projection. The [older proof](../../RE-004-node115-whole-fees-proof/README.md)
checked the other caller through unresolved helper symbols. The catalogue already
counts the extended caller as node115-dcopy-5ab80d0 under exchange. No new byte
registration, owner reassignment, denominator or gate change is requested.

The full .text FDE at ELF VA 0xfc735c spans 0x5ab80d0..0x5ab823b. Four E8
references from 0x5343898, 0x55cfb9d, 0x560c33b and 0x560e478 resolve to its
start. At 0x5ab80ea and 0x5ab80f8 tag 2 skips the leading user and 1 selects
it. The separate range test at 0x5ab812e skips the ranges for 2. Both loops
read the key at +24 and advance by 64. The low dword comparison at 0x5ab81c4
selects the middle batch. Calls at 0x5ab8123, 0x5ab81ac and 0x5ab821e select
0x56195a0. At 0x5ab81d4 the batch goes to 0x543dc50. The existing single and
batch evidence binds both to list pointer/length +0x1338/+0x1340. The Rust
option types and 482-word gap are projections of valid inputs. Other fields,
invalid pointers and the complete application type remain unresolved.

## Implementation and comparison

[Probe library](lib.rs) instantiates the same traversal with
layout-specific calls. The source in [main.rs](main.rs) retains both paths in the
link. The existing Cargo.lock, edition 2021, release ThinLTO, opt-level 3,
overflow checks and vendored tikv-jemallocator 0.6.0 are unchanged.
[Records](records.json) retain both object and linked caller bytes, target bytes,
symbol names, helper hashes, incoming calls and raw difference positions.
Two fresh builds agreed. 347/363 raw bytes and all 347 outside four PLT32
fields match. Only four disp32 values at offsets 84, 221, 261 and 335 are
excluded, each with addend -4. The linked executable's four calls resolve to
its corresponding Rust symbols. The compact twin fails destination validation.
All 363 one-bit target changes fail. No target data references in this caller.

The linked extended helpers measure 604 and 81 bytes against 663 and 1188.
Their bodies, map lookup representation, lazy defaults, diagnostic effects,
unwind equivalence and whole ELF identity remain outside the claim.
Three Rust tests include missing rows, absent and empty batches, repeated keys,
different raw and scaled volumes, exact maximum and overflow. The four compact
Python controls pass. See [log](offline.log).

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Cargo 1.95.0 (f2d3ce0bd), LLVM 22.1.2, Python 3.12, pyelftools 0.33
and GNU objdump 2.42. No captured executable runs. Only the independently
compiled tests run. The probe uses the original locked graph, resolving
relative dependencies to the same checkout. It builds compact first, then
replaces only the two Rust inputs inside the disposable workspace for two
independent empty-cache release builds. The installed compact crate and
all historical evidence remain unchanged.

```bash
p=research/work-items/RE-004-i3913-b-segments
d=$p/extended-layout
sha256sum -c "$p/MANIFEST.sha256"
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5ab80d0 --stop-address=0x5ab823b artifacts/node/115/hl-node
out=$(bash "$d/build.sh")
bash "$d/path-control.sh" "$out"
bash "$d/paired-tests.sh" "$out"
python3 -B "$d/replay.py" "$out" >"$out/records.json"
cmp "$d/records.json" "$out/records.json"
python3 -B "$d/metadata.py" "$out" >"$out/metadata.json"
python3 -B "$d/profiles.py" "$out"
python3 -B -m unittest tests/test_fees_i3913_b_segments_115.py
python3 -B "$p/verify.py"
# Run each strict historical test separately. Both failed here.
python3 -B "$p/verify.py" --build
python3 -B "$out/$p/verify.py" --build
```

The comparison enforces complete compact body and relocation equality between
the fresh original and both extended builds, including all symbol names.
The [historical result](current-baseline.log) is separate. Its exact test
still fails. A different checkout path may also change the new JSON, so
preserve any cmp failure. The alias path includes a random work directory.
Its fingerprints and symbols in [metadata.json](metadata.json) describe this
run only. The metadata test checks the relationships on each new run.

## Compact provenance experiment

The recorded compact object uses suffixes 6ae8a74a026f311d and
8c56be34b43804bd. The clean source and both extended builds here produced
a525fd2b1513e6f0 and 8a87a92877517ca8. All 363 compact object bytes
including the four empty disp32 fields agree. The differing names make
the relocation records unequal to the historical ones.

The path control moves the fees manifest alongside the test crate and
links its source directory back to the original. Its own path dependencies
resolve to the original directories. Cargo's fees fingerprint changed from
9475909625719781363 to 11280821234048214797 in the path field. The dependency
fingerprints, profile, rustflags and compiler stayed fixed. Cargo changed
fees metadata f886110207355a63 to d3fbaa0d5c9cb218 and segments metadata
8d1a5f17fa9276ff to fbd2c66fca89b18f. The artifact filename hashes are
separate fields.

[The crossed experiment](metadata.py) compiles the original sources at their
original paths with one set of dependencies, varying only the two crate
metadata values as compiler inputs. Each diagonal reproduced both names
from its corresponding Cargo object in LLVM IR. Changing only segments
metadata changed the batch name. Changing only fees metadata changed both
names. This is enough to reproduce the path experiment's suffix changes.
The old packet lacks the original metadata values and path fingerprints.
The specific historical cause is unresolved. Next recover those inputs
from an original build trace and rerun both strict tests.

## Profile control and repository checks

[profiles.log](profiles.log) gives package path fingerprint, profile
fingerprint, rustc metadata and Cargo filename suffix in that order.
At each path, debug and release use different metadata. Substituting
the debug metadata pair in the same optimized IR probe recovers both
names read by nm from the debug archive. Only the release objects were
compared to the target. The paired Rust tests use the same fees dependency
within each profile for original and extended sources.

On the working revision, make doctor passed. make verify stopped at the
tools/gas_auction_price.py packet digest. make catalogue-check reported
stale research/catalogue/components.json. Both files matched HEAD.
No global evidence or generated files were changed.
