# RE-012 #3927 · Owned replica style validator in node-runtime

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf on Boat. Automatic upstream
checkout failed on missing LFS object 20c23ae5… (owners.tsv.gz). The module
had no diff against origin/main ee38fbde8dec62a8a014d28f7267553dfddc16a7.
Unrelated checkout changes are excluded.

## Evidence

The sole library unit in src/node115-startup-output had a byte parser returning
tags and typed errors. Its settings and adversarial tests cover the reader,
writer order and stream conflict. It lacked the consuming CLI callback that
returns unit or an owned diagnostic. ReplicaStyleValidator now shares the
reader's parser. Explicit slice equality lets LLVM combine overlapping reads.
The library remains std-only. The separate offline probe takes the real method
address and selects vendored tikv-jemallocator 0.6.0 as in
RE-012-i3927-node-runtime-first-party-logic-wave13. Its record 8 already owns
the window. This reproduces that unlinked hash from the actual crate and
checks the data and LSDA independently. No new registry bytes or gate credit.

### Observations

Two RELATIVE entries point to 0x5659830. The CIE and FDE give the 369-byte
range in offline.log. All decoded direct branches land on instruction starts.
Length 7 compares overlapping dwords at 0 and 3, length 14 compares qwords at
0 and 6, and length 21 checks two 16-byte blocks at 0 and 5 using a combined
0xffff mask. Success stores the high-bit sentinel at 0x565995f. Rejection at
0x5659899 builds a buffer, requests 26 bytes and copies at offsets 10 and 0
from 0x94a8e6 and 0x94a8dc. The overlap yields "Matching variant not found".
Both paths skip the indirect release when the first input word is zero.
The 16 LSDA bytes match exactly. The protected range +132 through +159
includes the reserve call and selects cleanup +316, which checks the temporary
and input before resuming unwind.

### Inferences and limits

String ownership, Result and allocator roles are inferred from matching code.
An exploratory default allocator ThinLTO link yielded 355 bytes with free.
Earlier direct library builds also missed (546 bytes with byte patterns and
literal formatting). The locked probe gives 338/369 raw object bytes equal.
Only nine four-byte ELF displacement fields are excluded, listed with their
destinations in offline.log. All 333 remaining bytes and four referenced
16-byte loads agree. No target bytes enter the build. Callee bodies, indirect
dispatch context, CLI wiring, runtime I/O and whole-node identity remain open.
No captured program ran.

### Replay from repository root

Use an empty work/rt13c for a fresh build. Two builds produced identical
verifier stdout. The vendored allocator warned about mipsel and powerpc64le
cfg values. tests.log records seven passing integration tests including three
accepted strings and 51 rejections (42 substitutions, six length changes,
two empty capacities and one UTF-8 case). offline.log includes three rejected
corruptions. Baseline make doctor reported analysis ready and exact rebuild
unready. Baseline make verify passed 39 imports and 10044 packet manifests.

```sh
make doctor
make verify
p=research/work-items/RE-012-node115-part-node-runtime-13-proof
cargo +1.95.0 test -j2 --locked --offline --target-dir work/rt13test --manifest-path src/node115-startup-output/Cargo.toml
rustfmt +1.95.0 --edition 2021 --check src/node115-startup-output/src/lib.rs src/node115-startup-output/tests/validator.rs "$p/probe/src/main.rs"
python3 -B "$p/verify.py" >work/rt13-replay.log
diff -u "$p/offline.log" work/rt13-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
