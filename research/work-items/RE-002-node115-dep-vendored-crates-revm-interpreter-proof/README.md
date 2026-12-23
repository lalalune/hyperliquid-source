# RE-002 #3929 · Signed comparisons in the #115 revm interpreter

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `0010df541247368a9c7a766b44da5b31c066b551`. Static analysis only.

## Registration candidates

Six complete .text FDEs, 1,428 exact bytes, four distinct compiler sections.
Attribution is vendored-crates:revm-interpreter with an independent MIT stack
adapter and published MIT comparison code. No first-party credit. These intervals
had zero overlaps in the base catalogue windows. No registry or gate changes.

| Opcode | Target starts (hex) | Size each | bodies.bin offset | Adapter |
|---|---|---:|---:|---|
| 12 SLT | 2998e00 | 240 | 0 | split |
| 13 SGT | 2998a90 | 240 | 240 | split |
| 12 SLT | 4335200, 546ba50 | 237 | 480 | pop |
| 13 SGT | 4334ea0, 546b6f0 | 237 | 717 | pop |

## Observations

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) agree with nine
.rodata source paths starting at file offset 0x43096b. Neither bitwise.rs nor
i256.rs appears among them. The ELF names z_forks/revm-precompile separately.
There is no corresponding z_forks/revm-interpreter string. Local edits in a
vendored directory remain possible.

The [arithmetic packet](../RE-011-arith-exp-bitwise-115/README.md) identifies
the first pair. Starting from the copy sites in the [gas analysis](../RE-011-node115-dispatch-static-gas/README.md)
and [RETURN proof](../RE-011-node115-whole-evm-proof/README.md), verify.py
decodes each consumer from its FDE start, resolves the RIP-relative template
and checks the 2,048-byte stack copy via the memcpy GLOB_DAT import. Each
template has 256 RELATIVE slots to indexed text starts. Ten slots select the
six measured handlers. The verifier independently parses each measured FDE
and consumer FDE from .eh_frame using the TSV for record locations. It walks
both edges of conditional branches in every handler to two returns. All
instructions are reachable. No call, text relocation, normalization or mask
enters the six comparisons. The external memcpy implementation and later
changes to copied tables are outside the proof.

A length below two at +0x30 returns 0x2c. Otherwise the stack pointer at
+0x28 addresses 32-byte words. The handlers consume the top word, compare
sign classes, use a four-limb subtraction and zero test on equal signs, and
replace the next word with zero or one. Success returns zero. In the longer
pair the length store follows the top-word copy. In the shorter pairs it
precedes the copy. The two safe Rust stack operations reproduce these orders.
The prefix models the observed offset only. Source-level stack types, host
identity, gas policy and actual runtime selection remain open.

## Source discrimination

build.sh extracts Sign, i256_sign and i256_cmp verbatim from the checksum-pinned
revm-interpreter 41.0.0 src/instructions/i256.rs. The wrapper specializes the
ordering tests in bitwise.rs lines 35–49. It supplies U256 directly from
ruint and models the observed status ABI. This is a reduced rustc build,
without the full Cargo feature graph or upstream interpreter monomorphization.

| ruint input | split SLT/SGT | pop SLT/SGT | Result |
|---|---|---|---|
| 1.17.2 (published interpreter lock), 1.18.0 ([Wave 18 lock](../RE-002-node115-revm-alloy-wave18-census/harness/Cargo.lock)) | 244/244 | 241/241 | both miss |
| 1.19.0, 1.20.1 | 240/240 | 237/237 | identical archives, exact |
| 1.21.1 | 220/235 | 217/232 | misses |

The older limb comparison branches on individual differences. The matching
versions test the subtraction result for zero before borrow in algorithms::cmp.
Version 1.21.1 tests borrow first, allowing LLVM to omit the equality fold
for SLT. These results distinguish builds under the recorded flags. They
cannot uniquely pin either crate, rule out patches or establish node flags.
The [compiler archive](bodies.bin) contains only 1.19.0 compiler output.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0, binutils 2.42, Python 3.12.3,
pyelftools 0.32 and Capstone 5.0.7. From repository root with the #115
FDE index and target present, the static replay uses no crate cache.
For the independent rebuild, place the seven published archives named by
inputs.sha256 in work/inputs using crates.io static URLs of the form
`https://static.crates.io/crates/<name>/<name>-<version>.crate`.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-revm-interpreter-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" | diff -u "$p/offline.log" -
bash "$p/build.sh" work/inputs | diff -u "$p/build.log" -
```

Proof of change: The rebuild checks archive hashes before extraction and
compares compiler output to bodies.bin. Each of ten builds tests both
predicates on 49 ordered pairs plus stack lengths zero and one. The ELF
replay rejects each opposite predicate and each corrupted underflow immediate.

Runtime logs: [offline comparison](offline.log) and [compiler runs](build.log).
Only reconstructed Rust tests ran. No captured code executed.
