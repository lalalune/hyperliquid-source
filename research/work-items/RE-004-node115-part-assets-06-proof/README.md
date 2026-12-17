# RE-004 #3908 · Two consumers of the mixed tuple threshold

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and prior evidence base `c162a4ab1ecaa092dd566348d236dfde4fc0c585`.
The bounded question is when the two callers reach the selector and which
output bytes survive. Independent MIT Rust in
`src/node115-mixed-tuple-threshold/caller.rs`.

## Reproduce

From the checkout root on Linux AMD64, with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 and the repository's static evaluator available.

```sh
p=research/work-items/RE-004-node115-part-assets-06-proof
s=src/node115-mixed-tuple-threshold
mkdir -p work/a6
make doctor >work/a6doc 2>&1
make verify >work/a6verify 2>&1
cargo +1.95.0 test --offline --locked --release -j2 --manifest-path "$s/Cargo.toml" --target-dir work/a6/target
python3 -B "$p/verify.py" >work/a6/replay
cmp work/a6/replay "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: cargo.txt records all six integration tests including the
17,847 sealed rows. offline.txt records actual disassembly, FDE hashes,
compiler version and comparison counts. The verifier builds the no_std
library and imports caller.rs into a separate stdin driver with rustc --edition=2021 -O. The
driver sees inputs only. No captured program runs. See verify.py for the
complete commands. The crate has no external dependencies. Its existing
input_only_driver.rs and tests cover only select.

Proof of change: The prior RE-001-mixed-tuple-threshold-115 packet stops
at AL. RE-004-order-value-gate-115 models the classifier as a stub at the
second caller. Here write_checked_prefix composes select with the two
unsigned checks and the precise output footprint. No injected AL values.
The verifier reads the actual .eh_frame ranges via the prior packet's
elfview.py and decodes linearly from each FDE start. It walks selected
instructions and their decoded branch operands. At each direct call it
uses the same packet's native.evaluate (tools/decimal_scaled_u64.py) on
the real leaf bytes, memoized per input. All 28 leaf instructions visited.

| Caller FDE, ELF VA exclusive end | Entry | Direct call to 0x55ff9e0 | Return block | Visited caller instructions |
|---|---|---|---|---|
| 0x57c9f60..0x57ca54e | 0x57ca43e | 0x57ca47b | 0x57ca0c6 | 22 |
| 0x57ca550..0x57caa3a | 0x57ca874 | 0x57ca990 | 0x57ca591 | 28 |

Observed at the first entry, unsigned R14 <= RAX reaches the call via
0x57ca476 with RDI from [RSP+0x10]. RAX is supplied after the indirect
call at 0x57ca438. At the second entry the qword from [RSP+0x90] shifted
right by 10 must be at least 0x9502f9 and the unshifted word at most
0x1c6bf52634000. That gives the inclusive interval 10^10 through 5×10^14.
RBX supplies the object pointer here. Excluded edges stop at 0x57ca443,
0x57ca88c or 0x57ca8f4. None means no writes **yet**.

Both calls reach the full 100-byte FDE 0x55ff9e0..0x55ffa44. With AL=2
the caller writes only a little-endian 0x1a2 word. Otherwise it writes
0x78 as a word plus AL at +2. Both restore the output pointer from
[RSP+0x18] and return it in RAX. The Rust length models the write
footprint, not the native return register. The sentinel 55 aa cc separates
an untouched third byte from payload zero.

Runtime logs: offline.txt compares exact length and three bytes for 12,506
rows with zero mismatches, no masks. Each caller uses 5,949 compact leaf
inputs at upper equality plus boundary variations on the first 32 rows.
The matrix includes high-bit unsigned operands and adjacent values around
both fixed bounds. In-memory changes to the real caller bytes replace
JBE with JB (96 differing rows) and displace the AL store to +1 (44).
An initial verifier draft guessed 0x57ca890 for the low exit. Full decode
rejected that address and established 0x57ca88c.

## Limits

Product and limit are inferred roles. The slices assume valid disjoint
object, stack and output storage and the indicated register state. They
do not establish prior reachability, the indirect limit calculation, units,
error paths after excluded edges or whole-caller identity. No claim about
original ABI, compiler recipe, linked equivalence or component gates.
An exploratory checked-add Rust layout built to 88 bytes versus 100.
The prior RE-004-i3908-spot-meta-and-px-diff/activation-native packet
already reports 300/300 bytes at 0x55ff9e0, 0x2c6f290 and 0x55ff970.
Those are existing registration leads only. No new byte credit requested.
Next resolve the producer of RAX at 0x57ca438.

The first integration attempt modified lib.rs and failed make verify
because RE-001-mixed-tuple-threshold-115 pins that source hash. Restored
lib.rs exactly. caller.rs imports its public select and is included by
tests/caller.rs and driver.rs. It is outside the sealed library API.
