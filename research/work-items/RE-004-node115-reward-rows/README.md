# RE-004 · #3913 · Mutable reward rows

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 93d1b03f3. [Rust implementation](../../../src/node115-fees/src/reward_rows.rs)
and its module declaration in src/node115-fees/src/lib.rs.

## Evidence

Change types: non-ui

Proof of change: The [claim path study](../RE-010-claim-rewards-path-115/README.md)
identified the iterator called at ELF VA 0x3c180f3. The previously unregistered
FDE at 0x12a95d8 covers [0x4506370,0x45065c0). The complete Rust symbol
matches 576 of 592 bytes directly and all 576 bytes outside four displacements.
The single-unit trial produced 608 bytes. The 16-unit build produces 592.
The build setting is experimental.

Test results: [Offline log](validation.txt) records Rust 1.95.0, LLVM 22.1.2,
the comparator, three Rust tests and 76 Python tests. The new tests check
exhaustion twice, tree sizes on both sides of eleven keys, internal keys,
both slices of a wrapped deque, offsets and writes through each returned reference.

Runtime logs: [records.json](records.json) preserves the target body, raw
difference offsets, code relocations, relative bindings, exception bytes and
body digests. [rebuilt.hex](rebuilt.hex) contains the unmodified ET_REL
symbol. Two fresh builds gave identical objects. Flipping one bit in each
of 592 target bytes in turn was detected, including all 16 operand bytes.

## Observations

The writer [0x3c17fc0,0x3c18252) passes its stack iterator to 0x4506370.
The return at 0x3c180f8 tests rax, then uses rdx+8 for the pending amount
and rdx+16 for the cumulative claimed amount. The branch at 0x4506378
selects compact storage for tag two. Exhausting the first span swaps in
the second at 0x450638b. A yield advances 56 bytes and returns the value
eight bytes after the key. The tree path decrements the remaining count at
+0x40. Its key and value calculations at 0x4506571 use base+0x218 with
stride eight and base with stride 48. These support a u64 key and a mutable
six-word value. The meanings of the other four words remain open.

The mask includes only four compiler RELA fields with width four and addend
−4. PC32 at +0x235 and +0x244 reaches the Rust navigate.rs Locations
at 0x648f338 and 0x648f350 (560:47 and 173:36). The comparator follows
both object and captured path relocations. GOTPCREL at +0x23b and +0x24a
reaches 0x64df830, bound to 0x1680c10. All linked destinations are checked.
The 16-byte exception table at 0x33d894 matches directly. The FDE
instruction stream agrees after excluding four trailing DW_CFA_nop bytes
from the object. No unwind bytes enter the registered text extent.

## Replay

From the repository root with GNU objdump 2.42 and the pinned Rust compiler.

```sh
objdump -d -Mintel --start-address=0x4506370 --stop-address=0x45065c0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c17fc0 --stop-address=0x3c18252 artifacts/node/115/hl-node
p=research/work-items/RE-004-node115-reward-rows
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --lib reward_rows
python3 -m unittest tests.test_re010_claim_rewards_115 tests.test_fee_trial_referral_rewards_115 tests.test_fees_closure_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The packet covers the mutable iterator only. Construction in the writer,
allocation, panic helper implementation, CIE/personality identity and the
writer itself remain separate. Next compare the writer's tree discriminant
and span construction with the [referral selector](../RE-004-node115-referral-volume/README.md).
No captured binary was executed. No component gate changes.
