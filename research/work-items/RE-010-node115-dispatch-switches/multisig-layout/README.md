# RE-010 #3924 · MultiSig selector, reduction classifier and batch predicate

Component action-dispatch. Linux x86-64 node #115 at artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and comparison base 06d7c479df35e32c6186331527c9cce26e16ffa7.
Question: do the three independently compiled Rust sections agree without
masking when placed at the observed addresses with their call and data bindings?

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0 and Capstone 5.0.7:

```sh
p=research/work-items/RE-010-node115-dispatch-switches/multisig-layout
python3 -B "$p/link.py"
CARGO_TARGET_DIR=work/target/ad cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test reduction --test key_selector
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write for the hex and JSON outputs. The initial offline test lacked
secp256k1-sys. Running cargo fetch --locked --manifest-path src/action-dispatch/Cargo.toml
populated the package cache before the offline tests. No captured program ran.

## Evidence

Change types: non-ui

Test results: Two builds of each Rust section agreed. Four crate tests passed
including nested actions, mixed flags, unsigned limits and oversized batches.
Each of 33 separate +8 binding errors and 1,825 individual low-bit flips
across code and tables failed equality.

Proof of change: At ELF VA 0x2c127af the MultiSig wrapper calls via
0x64e7a78 to the classifier. The classifier tail jump at 0x36c3144 uses
0x64e8e28 to reach the batch predicate. Both slots have symbol-free
R_X86_64_RELATIVE records. The wrapper also calls the selector directly
at 0x2c12954. The script checks those wrapper instructions in the FDE
starting at 0x2c12690. The selector has 29 direct calls to 28 FDE starts.

| Complete FDE, exclusive end | Object equal bytes | Placed equal bytes | Registration source |
| --- | ---: | ---: | --- |
| 0x2bdb5b0..0x2bdb911 | 747 | 865/865 | 2bdb5b0.hex |
| 0x36c30f0..0x36c3175 | 125 | 133/133 | 36c30f0.hex |
| 0x41d5cb0..0x41d5d0b | 88 | 91/91 | 41d5cb0.hex |

Runtime logs: [offline.log](offline.log) includes compiler flags, hashes,
caller bytes, slot records, comparison results and Rust test output.

## Method and limits

The builds reuse RE-010-node115-key-selector-body, RE-010-node115-classifier-body
and RE-010-node115-reduction-classifier with their distinct compiler options.
The selector uses wire names paired with action-dispatch-tag-tables-115/arms.tsv
forward destinations and the previous key selector's three shared helper VAs.
The earlier classifier and batch packets supply slot and drop addresses.
records.json preserves the object relocations and placements. Before loading
the target, evaluate S+A-P on the Rust RELA fields (slot address for GOTPCREL)
and encode the 92 compiler destinations per table relative to its base.
The 368 bytes at each of 0x60a080 and 0x79afb0 agree exactly.

Propose replacing the three existing windows above using hex offset zero,
retaining previous candidates. Three raw matches, zero normalized-only,
zero unmatched in this set. No masks or extra code credit for tables.
The observed layout is an input. The probes have opaque helper interfaces
and inferred error storage. The original link order, destructor body,
exception metadata and whole-node identity remain unproved. No gate change.
Next investigate the repeated result conversion after arms 61 and 75 in
the two unequal direct and timed router builds.
