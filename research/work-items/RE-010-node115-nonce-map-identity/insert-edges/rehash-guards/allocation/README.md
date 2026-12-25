# RE-010 #3914 — nonce map allocation and control initialization

Linux x86-64 #115 l1-shared, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e9b8f002e6707d3883326de4a19cf44f1c11fb75. Static observations and
conditional layout inference. Files limited to this packet.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, readelf 2.42
and rustc 1.95.0 (59807616e). Reuses lookup-find/replay.py build(),
the same locked offline nonce_lookup Rust probe, ThinLTO profile and
vendor remaps as the parent comparison. No captured execution.

    d=research/work-items/RE-010-node115-nonce-map-identity/insert-edges/rehash-guards/allocation
    python3 -B "$d/check.py" >work/alloc-replay.log && diff -u "$d/offline.log" work/alloc-replay.log

## Evidence

Change types: non-ui
Test results: compare() on two fresh build() outputs under work/l1alloc/{one,two} produced identical reports. Rejected 40 probe and 43 target single-instruction mutations. Checked 59 bucket powers.
Proof of change: The resize packet left both new allocation calls open. Following insert_unique at 0x3ec738c via 0x64e6290 selects reserve_rehash [0x3ee0ed0,0x3ee1671). Compared [0x3ee0fca,0x3ee0fff) and [0x3ee12d0,0x3ee1364) with [0x2f25a,0x2f28f) and [0x2f55d,0x2f5e3). The first instruction of each layout block is at entry +250.
Runtime logs: offline.log includes both paths, instruction bytes, branch destinations, Rust relocations and both dynamic memset imports.

## Implementation and comparison

Given B in r13 (power of two from 4 through 2^60), the aligned offset
is 8B. Both reject carry or size above 2^63 - 16. Thus 2^59 passes
and 2^60 fails. The malloc call takes 9B + 16. Probe GOTPCREL
_rjem_malloc resolves to 0x6c230 and the corresponding target call
at 0x3ee12e2 resolves through 0x64df480 to [0x6355830,0x63558f2).
The role is inferred. Extents differ (178 versus 194).

On non-null return the probe retains offset in rbp and recomputes B+16.
The target reloads these from stack +80 and +8. Both pass pointer+8B,
255 and B+16 to memset@GLIBC_2.2.5. The target computes capacity before
that call and the probe after it. Stack +48,+56,+64,+72 hold control,
B-1, capacity (B-1 through eight buckets, otherwise 7B/8), and zero.

## Results and limitations

One unequal reserve pair (1954 versus 1953), no masks, registration
or gate. No malloc identity, runtime symbol binding, failure handling,
or full reserve equivalence claim. Next compare control conversion
and the memmove mirror on the in-place path.
