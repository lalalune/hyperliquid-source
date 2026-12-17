# RE-011-alt-provider-spec • #3918

Which HyperEVM path refreshes the read precompile provider in place?
Baseline 9243cbff1. Linux x86-64 hl-node #115 at artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are unrebased ELF VAs. The captured node is only read.

## Evidence

Following callers of the address insertion routine at 0x3ed7620 led
to three FDEs. The existing constructor 0x38be800 and address-set
builder 0x38be4a0 are joined by 0x3879900..0x3879d1e. Observations
from the latter and the inferred provider layout follow.

* At 0x387990c..0x3879919 the byte at RDI+8 is compared with SIL.
  Equality skips directly to the shared compare and setne at 0x3879cc1.
  A change between two spec values mapping to the same slot still refreshes.
* The 15-byte array at 0x7a1784 selects one of seven 96-byte slots
  at 0x64fe070. On the slow path the call at 0x3879ce0 initializes
  the slot. The pointer and requested spec are stored at +0 and +8
  before the call at 0x387995c clones the standard set from slot+40.
* Reserve for 21 additions when empty, 11 otherwise. Fetch each
  20-byte key in two loads at offsets 16 and 0 of a 32-byte entry.
  Check all 21 callback pointers against independent FDE starts and
  the address order 0x800, 0x813, 0x801 through 0x812, 0x814.
  At 0x3879c67 the old allocation at provider+16 is conditionally
  released via the slot at 0x64df4a0. Replace the 40-byte set.
  On unwind the temporary is dropped at 0x3879d11 before resume.

## Implementation and comparison

change.rs extends the existing RE-011-i3918-precompile-routing/provider.rs
probe in an ignored temporary directory. Reuse its types, static tables
and model of the standard set. The callback implementations, hasher,
standard registry initialization and original names remain unverified.
The change method is independently written. A first direct local assignment
produced 1,051 bytes with the slot selector at RSP. Returning the set
through an inline helper and comparing the request first yielded the
observed RSP+48 slot and 1,054-byte function. No truncation or padding.

Compile the three STT_FUNC bodies in one build. The constructor and
address builder must reproduce their original compiler hashes. Only
the constructor supplies symbol bindings via S = P + disp - A. Require
all occurrences of each symbol to agree. Independently recheck sdallocx
and unwind via RE-008-alt-serde-bytes. Apply S + A - P to the compiler
fields. Only then compare the two complete FDEs without masks.

| FDE | Bytes | Placed fields | Newly equal within body |
| --- | ---: | ---: | ---: |
| 0x3879900 | 1,054 | 71 | 261 |
| 0x38be4a0 | 854 | 67 | 234 |

The first is new aligned coverage. The second upgrades a previous
normalized match. The constructor remains a witness with no upgrade.
compiler.json retains the unlinked probe bytes and symbol relocations.
linked-comparison.json records bindings and raw differing offsets.
linked.bin holds only linked compiler output. Reject shifted symbols,
opcode corruption and one conflicting table addend. No identity gate.
Next identify the provider owner at the update call sites and trace
which enclosing operations can select each spec.

## Offline replay

From repository root on Linux x86-64 with Python 3.12.3 and Rust
1.95.0 (59807616e). The locked Serde harness supplies only the existing
tikv-jemallocator 0.6.0 release dependency. The Rust probe follows the
original provider's rlib object build with 16 CGUs, optimization 3,
overflow checks and edition 2021. The write pass compares two builds.
The test executable contains only the rebuilt probe. See offline.log.

```sh
export CARGO_TARGET_DIR="$PWD/work/target-consensus-evm-alt" PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-011-alt-provider-spec
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --offline --locked --manifest-path research/work-items/RE-001-node115-first-party-serde-thinlto-census/harness/Cargo.toml
python3 "$p/replay.py" --deps "$CARGO_TARGET_DIR/release/deps"
python3 -m unittest -v tests/test_alt_provider_spec_115.py tests/test_evm_i3918_precompile_routing_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3879900 --stop-address=0x3879d1e artifacts/node/115/hl-node
```
