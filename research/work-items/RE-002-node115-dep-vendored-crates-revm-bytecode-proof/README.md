# RE-002 #3929 — revm-bytecode legacy analysis in Linux x86-64 node #115

Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf. Boat's attempted update
failed on the unrelated owners.tsv.gz LFS object, leaving upstream changes
in the checkout. Only this packet is submitted.

## Observations

RE-002-node115-vendor-inventory and RE-002-build-provenance record an
unversioned vendor directory. The catalogue and seed names give no
version. The registered wave 4 ThinLTO new_legacy comparisons use
11.0.1. The RE-002-i3929-revm-alloy-ruint-tls-census also lists two
41.0.0 matches totaling 102 bytes. Neither identifies the whole crate.

The three 421-byte caller hashes in offline.log agree with the registered
windows. In each, the indirect call at +60 reads the same RIP-relative
slot 0x64e6d88. Its R_X86_64_RELATIVE addend resolves to 0x5bde030.
The verifier checks the four actual .eh_frame records against the focused
work/index/node-115-fde.tsv entries, decodes each complete range and checks
direct jump destinations against instruction starts. This includes cold
blocks and does not establish reachability of every instruction.

The common callee ends at 0x5bde572 exclusive. Four carry paths reference
legacy/analysis.rs through relocated Location records. The STOP case at
0x5bde247 falls through on carry. The three other carry branches jump to
the location loads. These paths converge on calls via 0x64df520 to
0x1681da0. The observed line/column pairs are 48/9, 51/9, 55/45 and
57/23. The corresponding addition sites in 11.0.1 are two lines earlier.
41.0.0 uses wrapping_add for PUSH advancement and expands the comment,
accounting for the shift. The two archives have identical bytecode/mod.rs,
including the slice expressions at 276 and 342. Its nine location records
cannot discriminate these versions.

## Interpretation and limits

The shared callee fits analyze_legacy. Signed byte comparison against
0x60 selects PUSH1 through PUSH32, advancing by opcode minus 94. JUMPDEST
sets bit offset modulo eight in byte offset divided by eight. The tail
adds missing immediate bytes plus STOP for nonzero final opcodes. The
wrapping addition of 26 and unsigned comparison with three adds another
byte for 0xe6 through 0xe8, testing the previous opcode when ending in STOP.

The 41.0.0 layout fits all four target sites. Unmodified 11.0.1 fails this
coordinate test despite the caller matches. A backport, other release or
local fork remains possible. Neither exact node source, pointer operation,
Cargo.lock, private edits nor build flags follow from this evidence.
The local src/node115-db/vendor tree for this crate equals the published
41.0.0 archive across 19 files. Its presence alone establishes no link
to the reconstructed node. The archive checksums come from the wave 4
w4_evm_crypto lock and the revm-alloy-ruint-tls census harness lock.
archives.log includes both upstream VCS revisions.

Full offline crate resolution lacked paste and, without defaults, bytes.
The probe includes the unchanged MIT analysis file (license in the vendor
directory) with Vec for Bytes, a BitVec holder for JumpTable and four opcode
constants. It builds with rustc 1.95.0 release overflow checks enabled,
bitvec 1.1.1 and four explicitly selected local dependencies. Cargo directory
metadata is generated in a disposable work directory. Only this probe runs.
Three compiler location pairs reproduce. The resize coordinate is absent
from the probe. The 24 instructions at [0x5bde0e0,0x5bde129) compare after
mapping RSI/R9 to cursor, R13/RBP to base and four jumps to corresponding
blocks. Nine padding instructions use RBP/RBX as accumulator. No other
operand masks. Raw loop sizes differ (73 vs 74). No registerable exact
window or gate change. Allocations, drops, other helper relocations,
exception handling and whole-body equivalence remain open.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on Boat. Replay from root
with Python 3, Capstone, pyelftools and the installed Rust toolchain.

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-revm-bytecode-proof
python3 "$P/verify.py" >work/revm-replay.log
diff -u "$P/offline.log" work/revm-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Proof of change: the unresolved caller slot now has one digest-bound
destination. Changing the parsed relocation addend by one is rejected.
1,552 source runs (1,489 distinct inputs) compare raw bitmap and padded
bytes against an independent reading of the target instructions. Cases
cover every first opcode and every incomplete PUSH length. This is static
target analysis with source replay. No captured binary was executed.

Runtime logs: offline.log contains FDE hashes, edges, control, raw loop
bytes and replay result. To repeat the separate archive check with pinned
public inputs, use the following commands from root after setting P above.

```sh
curl -fsSL https://static.crates.io/crates/revm-bytecode/revm-bytecode-11.0.1.crate -o work/rv.crate
curl -fsSL https://static.crates.io/crates/revm-bytecode/revm-bytecode-41.0.0.crate -o work/rv41.crate
python3 "$P/verify.py" work/rv.crate work/rv41.crate >work/revm-archives.log
diff -u "$P/archives.log" work/revm-archives.log
```
