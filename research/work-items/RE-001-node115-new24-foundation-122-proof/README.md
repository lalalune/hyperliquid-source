# RE-001 #3906 · London base fee at genesis

Worker new24-foundation-122, foundation assignment. The registered caller belongs
to evm / vendored-crates. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 00efe93c37332eb1bddaae5e4ee298a6e3a2415a. Independent MIT change to
src/reth-chainspec/src/spec.rs and this packet only.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. Five crate tests
passed with the change. Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
rustc 1.95.0. Replay from repository root with the base Git blob available.

```sh
set -e
P=research/work-items/RE-001-node115-new24-foundation-122-proof
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/reth-chainspec/Cargo.toml --target-dir work/b122
python3 "$P/verify.py" > work/replay122.log
cmp "$P/offline.log" work/replay122.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [Raw output](offline.log) shows 24 mismatches among the 40
representable cases before the change. Seven inactive conditions forwarded
three explicit fees each and three active conditions lacked the default.
After the change 70/70 agree with the static projection. The extra 30 cases
cover 2^64, 2^64+42 and u128::MAX. The verifier builds the same locked
crate and cases.rs with each spec.rs in separate temporary directories.
It skips wide input comparisons for the u64 baseline and checks that the
revised builder retains the entire input. Only locally built Rust runs.

## Observations

ELF VAs, ends exclusive. The verifier parses actual FDEs via x86_115.Image,
checks contiguous decode and direct jump boundaries. The empty seed catalogue
contributes no addresses. The [insertion study](../RE-002-node115-dep-forks-reth-chainspec-proof/README.md)
connects the initializer to build. Within [0x5bcc7b0,0x5bcc8c2), 0x5bcc867
calls 0x5bd51a0 with ID 11 and two words (2,0). Its name table entry and
the lookup at 0x5bcda2b independently identify London.

The [registered model](../RE-002-i11388-chainspec-builder/README.md) covers
[0x5bccf90,0x5bcd9e5). Recomputing against its pinned object gives 102 raw
byte differences within four-byte relocation fields. The call at +471 differs
at +473..475. Its GOTPCREL relocation names chainspec_make_genesis_header.
The linked call 0x5bcd167 resolves through RELATIVE 0x64ec230 to
[0x5bcd9f0,0x5bce4c1). This reuses the earlier object and relocation records.
No new compiler identity or masking claim. The [timestamp study](../RE-002-node115-i11388-b/README.md)
explicitly excluded London.

On equality 0x5bcdaeb loads the tag. Tag 2 tests value+8 for zero.
Tags 0 and 1 test value+16 for zero even when value+8 differs. Tag 3
takes the same path but is outside the model and untested. Tags 4, 5
and missing 6 clear the output tag. Active sets stack+0x58 to one and
+0x68 to 1,000,000,000. If Genesis byte zero has bit zero set, a single
qword at +16 replaces the default. Stores at 0x5bce3c8..0x5bce3d9 transfer
these slots to output +0/+8. The absent payload is ignored.

## Interpretation and limits

The matched builder layout identifies Option<u128> input and Option<u64>
header fee. The low-word load justifies truncation. Widening Genesis is a
public API change for typed u64 callers. lib.rs reexports spec and the sole
locked local dependency reth-ethereum-forks. hl-node reexports the crate.
The dependency searches a vector by name. Its active_at_block prefers
fork_block when present, so the London path matches TTD activation_block_number
directly. The two opposing TTD cases test that distinction. The constructor
observed above supplies Block(0). Other fixtures test callee behavior only.

The static interpreter follows the real entry through the first lookup
using an empty root or one leaf, with a byte comparator for imported memcmp.
Changing London to Londom in the leaf loses Some(17). It projects the
output reload and four fee instructions across unrelated work, checking
direct stack references and RAX preservation after reload. It assumes normal
returns and no indirect clobber. No full tree, unwind, state root, seal,
linked caller execution or whole-node equivalence claim. No new registerable
byte window or gate. Next question is how Cancun handles absent versus
explicit blob gas values in the same callee.
