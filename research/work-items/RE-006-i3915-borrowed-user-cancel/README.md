# RE-006 · Orderbook #3915 · Per-user cancellation with a shared key

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `cf51c042c7`. These two [historical residuals](../RE-001-node115-fde-residual-ledger/residual.tsv)
are the 708-byte variants between the previously compared 740-byte
cancellation functions. Addresses are ELF virtual addresses, ends exclusive.

| Dispatch call | Sweep | Call with flag 1 and reason 12 | Complete FDE | Unlink |
| --- | --- | --- | --- | --- |
| 0x54ca2f4 | 0x58fa2a0 | 0x58fa4f3 | 0x58f43e0..0x58f46a4 | 0x58e2a80 |
| 0x54c9dd4 | 0x58fa8c0 | 0x58fab13 | 0x58f49a0..0x58f4c64 | 0x58e36c0 |

## Observations

In both functions the user map starts at book+0xe8. The tree search
compares 20 bytes at node+0x3d0. The deque search calls 0x57f7bd0 and
checks the index against book+0x100 before wrapping a 0x70-byte stride.
On a hit 0x59130b0 selects IDs using the value, book+0x80 and the flag.
The loop advances through 0x51e1590. At +0x205 the original key pointer
moves from RBX to RDX for the call at +0x218. Both callees read the
last four bytes at +0x27 and the first sixteen at +0x2e. With the flag
set, the removal at +0x258 follows exhaustion and an occupied result
reaches 0x5957d20.

## Reconstruction and limits

The [earlier cancellation model](../RE-006-i3915-book-user-cancel/README.md)
and verifier are reused under MIT. Its by-value unlink argument required
a stack copy and produced 740 bytes. A shared reference reproduces both
708-byte bodies. The binary establishes the pointer behavior at this
boundary. Source-level ownership, the precise reason name, full user
state, selection policy, unlink effects and drop internals remain open.
The tests supply synthetic selected IDs and check wrapped and tree hits,
misses, reason forwarding, sorted order and repeated cancellation with
each flag. No helper, dispatcher, sweep or identity credit.

## Evidence

From the repository root with the versions in [offline.log](offline.log)

```sh
d=research/work-items/RE-006-i3915-borrowed-user-cancel
python3 "$d/verify.py"
CARGO_TARGET_DIR=work/test16 cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The two fresh locked Rust 1.95.0 ThinLTO builds use overflow checks,
-Csave-temps and -Crelocation-model=pie. One unmodified compiler section
matches each FDE at 669/708 raw bytes and 664/664 outside eleven four-byte
RELA fields. [Records](records.json) preserve every raw difference, source
symbol, addend and destination. The verifier checks the distinct unlink
FDEs and shared direct calls, both GOT entries and the unwind PLT jump
slot. Each case rejects two ordinary-byte flips, eleven altered operands,
a substituted sibling unlink destination and a missing relocation.
Registration checks overlap before and after insertion across all shards.
The two 775-byte sweep callers remain to be compared. Static analysis only.
