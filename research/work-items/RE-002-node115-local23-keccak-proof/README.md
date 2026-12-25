# RE-002 #3929 | Keccak consumer bindings in node #115

Linux x86-64 ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `67e4c2e9fbab12b463dc5025c96ea566b0611673`. Foundation,
vendored-crates, local23-keccak. The change consists of this README,
probe.rs, verify.py, offline.log and MANIFEST.sha256.

## Which Keccak implementation do the consumers call?

The new result covers **135 update → memcpy → finalize sequences across
119 distinct FDEs**. Every direct RIP-relative FF 15 call in .text to
either of the two identified GOT slots participates in one of these pairs.
The prior [linked comparison](../RE-002-node115-p256-keccak-sha2-link/README.md)
established the three tiny-keccak 2.0.2 candidate bodies. This packet
independently checks the archive and report hashes, compares all 3,241
source-built bytes with the ELF and follows the consumer references.
No new matched code or milestone credit is requested.

All addresses are unrebased ELF virtual addresses. The verifier reads the
.eh_frame_hdr search table and checks each containing FDE's own PC-relative
start and range in .eh_frame. It decodes from the start through the second
call to the hash library. Each row in offline.log gives that start, three
call PCs and three RSP-relative offsets in hex. For example, in 0x14ceb60
the calls at 0x14cee1e, 0x14cee39 and 0x14cee4c use state +0x150,
copy +0x70 and output +0x30. The bindings are

| Slot | Resolution | Evidence |
|---|---|---|
| 0x64e0148 | update 0x5cda910 | RELATIVE, 1,066 bytes |
| 0x64df508 | memcpy | GLOB_DAT, dynamic symbol |
| 0x64e0150 | finalize 0x5cdad40 | RELATIVE, 765 bytes |
| 0x64ecb70 | permutation 0x5cda380 | RELATIVE, 1,410 bytes |

Both update and finalize have two direct GOT calls each to that permutation.
The caller check tracks stack LEAs and register copies under SysV AMD64
through straight-line instructions, invalidating volatile registers at calls.
All 135 sequences pass the update pointer as memcpy source, set EDX to
224, then pass the copy destination to finalize with EDX set to 32.
All have a qword 136 followed by a word 1 eight bytes later. For 133
updates these stores are tied to state +208 and +216. At 0x36c9d5a and
0x4fadee9 the input state is tracked only as incoming R13. At 0x4fadee9
and 0x5a373c8 the destination is tracked only as incoming RBP and R13
respectively. These are local register identities at the stores, without
a claim about earlier paths. The observed layout and widths support
Keccak-256 use. This scan excludes other call encodings and makes no
reachability, complete initialization or runtime claim.

## Independent builds and remaining identity gap

probe.rs invokes the published with_f1600 interface on 25 u64 lanes.
The two Apache-2.0 OR MIT sources are under
`src/node115-db/vendor/keccak-0.2.2` and
`src/node115-l1-block-number-precompile/vendor/keccak-0.2.4`.
The verifier builds each separately with cfg-if 1.0.5 from net-utils,
rustc 1.95.0 (59807616e), -O, edition 2024, x86_64-unknown-linux-gnu,
soft backend, no optional features. It emits objects only. Both 192-byte
round tables match the data at 0x94c518 referenced from the permutation.
The same table occurs twice in the ELF. Each probe's sole PC32 field
is placed as table VA minus four minus field VA, without masks.

| Candidate | Bytes | Equal bytes in first 1,410 after placement |
|---|---:|---:|
| 0.2.2 | 1,432 | 100 |
| 0.2.4 | 1,441 | 111 |

The shared data is insufficient for attribution. Neither tested configuration
reproduces this FDE. The binding supports the existing tiny-keccak candidate
at these consumers. Exact Cargo ownership, other profiles, other versions
and use elsewhere remain open. A distinct caller or independently matching
object outside these slots would be needed to credit RustCrypto keccak.

## Offline replay

From the repository root with work/ available, installed Rust target,
Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7 as tested, run

```sh
p=research/work-items/RE-002-node115-local23-keccak-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The isolated run used a temporary copy of the scripts alongside the two
hash-checked prior inputs under work/. No target execution. Two in-memory
changes independently fail the caller checks. At 0x14cee45 changing 32 to
31 fails the output length check. Redirecting 0x14cee1e to the adjacent
finalize slot fails the update binding even though both callees are valid.
