# RE-002 #3929 — vendored hashbrown 0.15.2 on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base `919b287a3862753dd12f04ad84b687978d2d14cb`. This packet owns only the source comparison and caller evidence here.

## Observations

The [inventory](../RE-002-node115-vendor-inventory/) and [build facts](../RE-002-build-provenance/) agree with the one vendor suffix at file offset 0x43b91e. The full path starts at 0x43b901. There are 154 RELATIVE-backed location records with 26 distinct in-line coordinates for src/raw/mod.rs. In particular the LEA at 0x2a34c84 selects 0x64459e0, line 35 column 40. Its neighboring operands select the capacity overflow literal and panic_fmt. The prior coordinate test alone cannot identify compiled code.

The [offline log](offline.txt) gives the FDE 0xd79b88 body [0x2a34bd0,0x2a34d14), all instructions, seven RIP destinations and 65 direct E8 sites in 65 different FDEs. The verifier checks PC-relative FDE starts and ranges against .eh_frame via the two observed CIE encodings, linear-decodes callers from their starts and traverses the constructor's branch graph assuming panic_fmt and handle_alloc_error do not return. Caller lines end with the previous instruction's operands. All 65 pass capacity in RSI from R15 (43), RBX (16) or R14 (6). This scan excludes indirect edges and does not prove reachability of every caller.

In the caller at 0x2a8ccc0, zero R14 branches around the call. At 0x2a8ce0b RDI points to RSP. A second allocation takes R14 times 32 with overflow checks. On success two 16-byte loads from RSP and RSP+16 copy the constructor result to RSP+0x88 and +0x98. The caller stores R14 and the second pointer at +0x70 and +0x78. Both allocations use slot 0x64df480. Its RELATIVE addend selects the catalogued _rjem_malloc at 0x6355830. The verifier hashes the registered allocator and both error helpers and checks memset's GLOB_DAT symbol. Actual dynamic binding is unknown.

## Interpretation and falsification

The 324-byte body fits RawTable::with_capacity_in for an eight-byte element. Zero selects sixteen FF bytes at 0x450150 with mask, growth and count zero. Nonzero small requests take four or eight buckets. Larger requests guard multiplication by eight, divide by seven via multiply-high, then round up to a power of two. The mask bound precedes the aligned eight-byte stride calculation. Carry or length above 0x7ffffffffffffff0 goes to the same overflow site. The body fills buckets+16 control bytes with FF and returns control pointer, mask, growth and zero count. A null allocation takes the alignment-16 error edge.

The independent Python reduction reads immediates and addressing from the logged instructions. It is a manual model, not execution of the capture. The public crate's empty-table try_reserve exposes allocation layouts through intentional allocation failure. This tests shared layout arithmetic (raw/mod.rs lines 162 and 1440) via a fallible path. Real HashTable<u64>::with_capacity also checks empty length and capacity for sampled requests through 4096. Log columns give requested capacity, size, alignment and observed capacity (-1 if skipped). The pair 0 1 denotes capacity overflow and 0 0 denotes no allocation. All 380 cases agree, including the transition above 7 × 2^56. Flipping the SIB scale bit at 0x2a34c53 in memory changes the first allocation from 52 to 36 bytes and is rejected independently of the ELF hash.

The archive (MIT OR Apache-2.0, packaged VCS revision 6c17446b6003a3abee8c7909aaf541e504b4a5dd) and raw module hashes are logged. Rust 1.95.0 with inline-more alone, -O and overflow checks produces a 341-byte unlinked wrapper. Only 32 of the first 324 bytes agree at identical offsets, without masks. Its eight unresolved fields include the allocation shim and __rust_alloc where the target calls the allocator slot directly. The runtime rejection hook is disabled for that object. Exploratory single-wrapper ThinLTO and fat LTO with the system allocator also missed (371 and 369 bytes). These exploratory sizes are excluded from the replay claim. No target Cargo lock, feature set, global build flags, concrete Rust type, private caller name or absence of local edits follows. The constructor had no overlapping catalogue window on the base. Coordinator lead only, zero newly qualified bytes.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3.12, Capstone 5.0.7, pyelftools 0.32, rustc +1.95.0. Run from the repository root with the FDE index present. The only download is the pinned published build input. The verifier itself is offline.

Proof of change: reproduce the target disassembly, caller census, source mismatch and boundary/control results with these commands.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-hashbrown-0-15-2-proof
mkdir -p work/hb
curl -fsSL https://static.crates.io/crates/hashbrown/hashbrown-0.15.2.crate -o work/hb/h.crate
make doctor
make verify
make reproduce
python3 "$p/verify.py" work/hb/h.crate >work/hb/replay.txt
cmp "$p/offline.txt" work/hb/replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
