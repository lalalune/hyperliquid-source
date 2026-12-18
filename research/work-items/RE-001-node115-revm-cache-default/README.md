# RE-001 #3929 · REVM cache creation and rehash cleanup

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 44136e308d. Foundation allocation. Unattributed S3 entries for
0x5be62f0 and 0x5be4280. Can the eth_call adapter's temporary object
and the cleanup for its 40-byte map elements be reproduced together?

## Evidence

Original ELF VAs, exclusive ends. From RE-011-node115-eth-call-context-lifetime,
0x2a098f4 passes rsp+0x378 to the call at 0x2a098fc. We verify its GOT
slot 0x64e6f58 and RELATIVE addend 0x5be62f0. The entire constructor
[0x5be62f0, 0x5be65e3) matches revm-database 41.0.0 Cache::default.
Two calls at 0x5be63ab and 0x5be63f8 reach the same hashbrown insert
at 0x5be54c0. The public source inserts default bytecode under
KECCAK_EMPTY and the zero hash. The probe verifies both halves of
the 32-byte constant at 0x4585a0 and the default reference via
0x64e6c78. The empty table at 0x64bf8e8 points to sixteen ff bytes
at 0x450150. Six object TPOFF32 relocations refer to the same
foldhash per-hasher seed and all six target FS fields contain -1400.
That observed offset is checked explicitly, without claiming a
complete TLS layout.

The insert FDE [0x5be54c0, 0x5be5704) calls via 0x64e6c98 at
0x5be56c2. Its addend 0x5be4680 identifies the reserve routine.
At 0x5be470f the target loads r8 with 0x5be4280, passes 40 in ecx
and calls 0x5be3ee0. The compiler's reserve_rehash has a PC32
reference at +0x428 to a local FnOnce callback and stores the same
40-byte stride alongside it. The reserve bodies differ in length
(1,824 source vs 1,085 target). No credit for reserve. The callback
[0x5be4280, 0x5be4295) decrements the Arc at +32 and tail-jumps
through 0x64e4fa8 on zero. The same compiler drop_slow symbol and
target GOT slot occur in the constructor and insert. This supports
a 32-byte key plus Bytecode value. The two other callback copies
mentioned in RE-002-node115-hashbrown-arc-link receive no credit.

## Reproduce

Repository root, Linux AMD64, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 (59807616e), LLVM 22.1.2.
Cache the Wave 3 revm41 lock and bytes 1.11.1. The independent probe
takes the public constructor's address. build.sh verifies the only
lock change (bytes), uses the wave release profile and compiles the
probe with ThinLTO, overflow checks and eight units. No target execution.

```sh
set -eu
p=research/work-items/RE-001-node115-revm-cache-default
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/cache-a work/cache-b; do
    python3 -B "$p/replay.py" --check "$out" > "$out.log"
    diff -u "$p/offline.log" "$out.log"
done
```

Initial capture used --record and --register in separate roots, then
make catalogue. Two builds reproduce objects.bin and records.json.

## Results and limitations

| Dependency | VA | Raw equal | Equal outside object fields | LSDA |
| --- | --- | ---: | ---: | ---: |
| vendored-crates | 0x5be62f0 | 640/755 | 623/623 | 48/48 |
| rust-core | 0x5be4280 | 18/21 | 17/17 | absent |
| insert, supporting only | 0x5be54c0 | 559/580 | 552/552 | 28/28 |

Only compiler PC32, PLT32, GOTPCREL and TPOFF32 four-byte fields
are masked. Insert's PC32 addend -5 includes the trailing immediate.
All displacements, including TLS, are independently checked. Flipping
each field, changing the first opcode, truncating a body or corrupting
the LSDA is rejected. No data placement credit. The reserve mismatch,
inner rehash, global seed initialization, Arc slow path, full CFI,
exact dependencies and whole-node identity remain open. No gate
change. Next test how outlining rehash_in_place affects the reserve
extent and its callback setup.
