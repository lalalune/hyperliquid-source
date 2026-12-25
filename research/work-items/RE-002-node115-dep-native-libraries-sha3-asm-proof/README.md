# RE-002 #3929 · owned Keccak inputs at the #115 sha3-asm interface

Tested base `9db3ecb8aeb997a60d0e196669550811521923cf`, Linux AMD64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Changes confined to this packet (Rust model, verifier, offline
log, README and checksum manifest).

## Coordinator candidates

Replace the comparison evidence for six 405-byte `node115-i8595-al-*`
alloy-primitives windows from [the census](../RE-002-i3929-alloy-rlp-vendor-census/README.md).
The suffixes 143d110, 1441040, 1702ac0, 26746c0, 467f040 and 57c1c40
are their ELF entry addresses in hex. Raw differing bytes in that order
are 40, 39, 40, 40, 39 and 29. Of 240 bytes in 60 relocation fields,
13 already agree. The fresh object matches the census object body and
relocation shapes. Comparing every literal span and independently
evaluating each signed S+A-P field gives 2,430/2,430 versus 2,203/2,430
raw. No masks, code edits, new text extent or gate changes.

## What distinguishes these callers

The [borrowed probes](../RE-002-node115-dep-vendored-crates-keccak-asm-proof/README.md)
do not explain these two release sites per body. The input supplies
capacity, pointer and length at offsets 0, 8 and 16. After the 32-byte
squeeze, zero capacity skips deallocation. The exceptional path also
tests capacity, conditionally releases the allocation and resumes unwinding.
A preliminary plain Vec by-value build gave 411 bytes and passed alignment
1 to Rust deallocation. The 405-byte model uses a drop guard calling
_rjem_sdallocx(pointer, capacity, 0) on both paths. It assumes a compatible
jemalloc allocation and valid Vec invariants. Compile to object only.
The original Rust type, allocator inlining mechanism and caller ownership
remain inferences. Constructing the guard inside the function also produced
405 bytes with different registers. Length alone would accept that mismatch.

The verifier identifies helpers from disjoint raw-equal catalogue windows,
checks their ELF hashes and finds unique RELATIVE slots by addend.
The two absorb calls and squeeze reach 0x633a380 and 0x633a460. It rechecks
all 1,613 bytes of the [native rebuild](../RE-002-node115-keccak-native-link/README.md).
The cleanup helper is the 165-byte jemalloc window at 0x635de30.
The checked subtraction reaches 0x1681e40. The location comes from the
unique path pointer and compiled length, line 113 and column 40. Dynamic
symbol relocations identify memcpy, memset and the PLT jump for
_Unwind_Resume. Runtime bindings remain unknown.

Each indexed FDE is checked against the fresh object using its CIE
back-reference, PC-relative start and LSDA pointer, including all CFA
instructions. Each 76-byte FDE and 24-byte exception table matches
(600 bytes total). Placement uses indexed addresses. The shared CIE
personality pointer is excluded from the claim. The ULEB call-site table
covers [0,200), [200,213), [213,405). Only the middle interval has a
landing pad (+375, action 0). CFG traversal follows that cleanup from
the panic call, conditional branches and normal returns. Each function
has 96 reachable instructions plus the checked unreachable ud2 at +213.
Flipping bit 3 in the cleanup displacement at +393 in an in-memory input
must fail the decoded edge check independently of the target hash.

## Provenance and replay

Inventory and build provenance record only a versionless keccak-asm
state.rs lead. The 0.1.8 BSD-3-Clause state file is compiled unchanged
with path remapping and independently declared FFI. No upstream source
is redistributed. The [version comparison](../RE-002-node115-keccak-version-compare/README.md)
found the same scalar text for sha3-asm 0.1.8 and 0.1.9. Neither a
unique lock, local fork changes, exact flags nor whole-node equivalence
follows. The log includes tool versions, command, object hex, actual
relocations, helper hashes and individual comparisons.

Stage the single public input if missing, then run offline from the root
with the existing FDE index, Python, Capstone 5.0.7, pyelftools 0.32
and rustc +1.95.0. The verifier checks the archive digest before use.

```sh
set -e
d=research/work-items/RE-002-node115-dep-native-libraries-sha3-asm-proof
mkdir -p work/sha3
test -f work/sha3/k.crate || curl -fsSL https://static.crates.io/crates/keccak-asm/keccak-asm-0.1.8.crate -o work/sha3/k.crate
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" >work/sha3/replay.log
cmp "$d/offline.log" work/sha3/replay.log
```

`make doctor` passed. `make verify` exited 2 on both the initial
7d2f6c337a checkout and the tested base during verify_packets with
`Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`.
That file and its referencing packet remain untouched.
