# RE-002 #11389 · Does one Rust build reproduce the collector and both unwind paths?

Foundation, rust-alloc. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 42bbb8a88a202f31fc492b4894edc495d1a9ad38. Static ELF VAs.

## Evidence

The earlier RE-002-node115-take-collect-row88 packet left the source
guard open against an assumed 128-byte target. The #115 FDE at
0x11bc668 specifies [0x2ee76e0,0x2ee7753), exactly 115 bytes.
Following the collector's own relocation symbols into that harness's
post-ThinLTO objects gives both complete guards from the same build.
The independently compiled ../take-88-guards probe had 24 fixed
collector differences. The locked three-unit build eliminates all 24.

| FDE start | Before placement | After | LSDA VA | Identical bytes |
| --- | --- | --- | --- | --- |
| 0x2eea5d0 | 288/308 | 308/308 | 0x28fae0 | 28 |
| 0x2ee7920 | 72/86 | 86/86 | 0x28f86c | 12 |
| 0x2ee76e0 | 101/115 | 115/115 | 0x28f834 | 12 |

The caller and ownership analysis is in ../take-88-guards. The
collector's [240,245) region covers destruction of the uncollected
suffix and leads to +273. Both cleanup calls within [276,294)
share landing offset +302, the panic-in-cleanup call. The guards
themselves protect slice destruction with pads +55 and +80.
Object .eh_frame PC32 pairs connect each code section to its exception
table. The table comparison uses the entire compiler section at the
indexed LSDA VA including padding. No masks. The 13 code fields use
S+A-P with the prior slice and guard VAs, RELATIVE slots for release
and cleanup panic, and the resume PLT. Reversing guards, omitting
each relocation, and one-bit mutations at each code and table byte
all fail. Raw hex, symbol links and decoded sites are in offline.log.

## Controller handoff

Upgrade node115-take-collect-row88-2eea5d0 using placed hex. Retain
node115-slice-guard-2ee7920 and node115-i3929-hse-2ee76e0 with
the preceding packet. Consider the three LSDA comparisons separately
after checking overlap. No new code length or gate requested.
The linked slice is 324 bytes against 934 at 0x2ee8820. Its role
and address are bound, its implementation remains separate. No CFI
byte comparison, original row identity or imported code claim.
Next test the same collector with the 934-byte slice specialization.

## Reproduce

Use a fresh work/i11389/takepair under the repository root. The
prior packet's Cargo.lock pins tikv-jemallocator 0.6.0. Warm offline
cache, make fde-index, rustc 1.95.0, release ThinLTO with overflow
checks and three CGUs, Python 3.12.3, Capstone 5.0.7, binutils 2.42.
Only compiler outputs are inspected. No captured code runs.

```sh
d=research/work-items/RE-002-node115-i11389-a/take-88-collector
CARGO_NET_OFFLINE=true bash research/work-items/RE-002-node115-take-collect-row88/build.sh work/i11389/takepair
python3 "$d/place.py" | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The initial make verify reported a digest mismatch for
src/evm-rpc/src/handlers.rs. Initial catalogue-check failed at
byte_progress.py:390 on missing evidence pins. Neither path is edited.
