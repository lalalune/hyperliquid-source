# RE-008 · #3926 · Certified block hashes in the mempool

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `18dbcb341`. The question is whether the ring and tree paths,
conflict reporting and miss handoff at ELF VA 0x2e1fe30..0x2e20047 can
all be reproduced from one Rust function.

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) includes two object builds,
instruction and edge mutations, the locked consensus suite and vendor
warning counts. Repository checks run separately.

Proof of change: The prior [QC packet](../RE-008-node115-qc-consume-emulation/README.md)
records the caller and outcomes. The logical voting map previously covered
only the tree. The new [observer](../../../src/node115-consensus/src/voting/certified.rs)
can use either representation and preserves separate insert and diagnostic
boundaries. It is an independent physical projection. The existing public
vote state still uses its logical tree.

Runtime logs: [Comparison](records.json), [unlinked Rust function](rebuilt.hex)
and [test results](validation.txt). No capture execution or signing.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 and LLVM 22.1.2.

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-7
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```

## Observations

The process-QC caller at 0x2e0878c enters this 535-byte FDE. At +0x1d
the negation overflow distinguishes a tree from a ring. The tree search
reads a u16 count at node+0x1c2, keys at +0x168 and child pointers at
+0x1c8. The ring path calls the [alloc search](../RE-001-node115-foundation-map-search/README.md)
at 0x24c5f50 and checks the returned index against the length before
wrapping it by the capacity. A missing row calls 0x2cacdb0 on the object
at +0xa0. On a hit, two 16-byte comparisons cover the complete digest.
Only a conflict goes through slot 0x64e0b18. The two mempool.rs Locations
are 818:17 for reporting and 826:44 for insertion. Both the nested
templates and the CONFIGURATION ERROR label are checked as data.

The [tests](../../../src/node115-consensus/tests/certified_hashes.rs)
replay the retained record.tsv rows, including their ring splits, with
10 equal, 15 miss and 10 conflict outcomes. Rust constructs its own trees
from the logical rows. No particular tree height is forced. Additional
controls exercise every single-byte position and an out-of-range hit.

## Build and limits

The [probe](probe.rs) models offsets and opaque operations. The
[formatter type](backend.rs) is a transparent 32-byte digest in a separate
unit. Its Display implementation is outside the comparison. The probe
keeps the key address visible across search using black_box on the local
slot. The shared-reference version yielded 565 bytes with the round held
in a register. No search mutation is assumed. The diagnostic flags have
six distinct one-byte fields. Using a six-byte array instead coalesced the
stores in an early 530-byte experiment. Field names, the full diagnostic
type, insertion policy and formatter semantics remain unresolved.
The verifier stages whitespace for the two observed caller coordinates.
The probe is never linked or executed.

[Verification](verify.py) masks only the 12 four-byte PC32, PLT32 and
GOTPCREL operands backed by ELF RELA records. 487/535 raw bytes agree.
All 487 unmasked bytes agree. Applying S + A - P at the recorded placements
reproduces all 535 bytes. Ten instruction mutations fail the masked check.
Each changed displacement passes masking and fails the full prediction.
One relocation-qualified window, zero raw-equal windows. No additional
helper credit or gate change. The next unregistered closure FDE by size
is the 567-byte RPC reference at 0x5b9cab0.
