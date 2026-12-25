# RE-006 #3915 · Updating the two client order ID indexes

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting source `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
MIT Rust adapted from the [tracker map investigation](../RE-002-i11389-cloid-tracker-maps/).
Its negative result and imported vendor files remain unchanged.

## Evidence and result

Two spot engines at 0x5905cf0 and 0x590da50 register client IDs through
slot 0x64e5a88 at 0x5908287 and 0x590ffe7. Perpetuals use that same
slot at 0x590401c and 0x590bd7c. It resolves to the 537-byte FDE
0x434ddd0..0x434dfe9. Both the target and the compiled registration
method contain 11 calls to nine distinct helper roles. All nine
helpers run during offline replay. [records.json](records.json)
includes exact site bindings, helper extents and hashes, raw RELAs,
unplaced control bytes, the complete placed candidate, CIE/FDE data
and samples of the ordered maps.

A user selects a pair of maps. Inserting order ID to client ID comes
first. An identical previous pair causes immediate return. A different
old client ID is removed from the reverse index with swap removal.
Inserting client ID to order ID then displaces any previous order ID
from the forward index, again by swap removal. A collision in both
directions can change the order of both dense vectors. The test
that begins with four pairs and changes 1 to client 33 ends with
forward IDs [1,2,4] and reverse values [4,2,1].

The participant names and types in [tracker.rs](tracker.rs) are
inferred. The bool test that had differed in the earlier comparison is
at offset 429. #115 compares the **low dword** at result +8 to 1 and
loads the old ID from +16 only on equality. The other bits and the
source enum's type are unproved. The boundary build expresses exactly
this read through a repr(C) carrier for the Rust prehashed insert call
at 0x3ecb840. The absent payload may be uninitialized. The normal
implementation calls IndexMap::insert with no FFI. On the same scratch
profile that version produces the same-sized body with differences at
offsets 429, 433 and 434. The [earlier comparison](../RE-002-i11389-cloid-tracker-maps/README.md)
found this same three-byte discrepancy before its harness changed.

## Test design

The compiler for the comparison is rustc 1.95.0, LLVM 22.1.2,
edition 2021, staticlib, release, overflow checks, static relocation,
saved objects and ThinLTO. Only the verifier copies indexmap 2.7.1 into
scratch, exposes its prehash method and result, and adds three inline
hints. The five edits are retained in the record. Cargo.lock and the
vendor paths pin the actual offline dependencies. There is no change
to the crate algorithms. The native replay uses the unmodified crates.
The observed-ABI build leaves the one Rust declaration unresolved
until placement and is never run on the host.

Two clean observed-ABI builds reproduce the same full STT_FUNC and
RELA records. 497/537 bytes agree raw, all 493 bytes outside the 11
actual R_X86_64_PLT32 fields agree, and all 537 bytes agree after
linking to the observed callees with S+A-P and A=-4. No masks remain.
The CIE and the placed FDE agree. The added registration covers just
the first-party method. None of the nine callee bodies count here.

The [offline verifier](check.py) uses the synthetic memory, allocator,
seed and C library handlers from the
[whole matching replay](../RE-006-node115-whole-match-call/).
There is no captured node execution. It runs original and rebuilt
methods on 204 inserts into growing maps under multiple owners, then
14 operations checking five deliberately inconsistent states. Individual
maps stay well formed. For example, the early return leaves a missing
reverse mapping absent. A stale colliding reverse mapping can even
erase the new forward entry. These are corruption controls, with no
claim that placement can create such a state. The four native tests
include a comparison of both dense vector orders after all 204 regular
inserts, driven by the interpreter. The verifier also checks all 214
prehashed returns, 22 of which displace IDs. All 141 instructions run,
and the replay detects all ten independent conditional jump inversions.
The static checker rejects a bit edit at every byte, 44 malformed
relocation fields, eleven wrong callees, a removed RELA and truncation.

## Reproduction

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.32, Capstone 5.0.7 and the toolchain above, run

    p=research/work-items/RE-006-i3915-spottracker
    mkdir -p work/spotloop
    python3 -B "$p/check.py" > work/spotloop/tracker.log
    diff -u "$p/check.log" work/spotloop/tracker.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The verifier invokes the fourth Rust test with the #115 trace. An
ordinary Cargo test run without this trace skips that test. Initial
recording uses --write. Reaching this bounded registration method
does not establish placement, cancellation, trigger or engine
equivalence. No full-scope gate changes.

## Checkout paths

An independent checkout reproduced the body and placements but changed
Cargo's crate hashes and LLVM's numeric module suffixes for the same
IndexMap and hashbrown methods. The saved records keep the original raw
symbols. Both clean local builds must agree exactly. Across checkouts the
record comparison ignores only these two identifier components, checking
the full Rust path, section prefix, presence of the LLVM suffix and the
alias pattern across both profiles. Placement and helper checks use the
actual symbols before this comparison. No additional bytes are masked.
