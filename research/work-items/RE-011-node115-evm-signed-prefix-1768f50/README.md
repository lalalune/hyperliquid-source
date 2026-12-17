# RE-011 · #3918 · Unwind of a partially converted signed list

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice A, bx_kg44v4m7_agent-1. This packet and research/byte-windows.json
replace the failed node115-i3929-hse2-1768f50 candidate in place.
The [original wave 2 record 95](../RE-002-i3929-harness-same-extent-wave2/census.json)
and prior_candidate retain the negative result. This stays a rust-alloc
dependency. No first-party bytes, new intervals or gate changes.

## Observation and interpretation

The [signed list converter](../RE-011-node115-evm-signed-list-1768fe0/README.md)
calls the complete ELF VA interval [0x1768f50, 0x1768fd7) at 0x17691f1.
The guard reads two pointers, subtracts them, shifts by four and multiplies
by the modular inverse of 19. For a valid initialized range this computes
the count in 304-byte units. An empty prefix skips both calls. The loop
saves the next pointer before calling 0x1768cd0 at 0x1768f90. Its landing
pad continues at that next element and calls 0x1768cd0 at 0x1768fbf.
There is no release of the containing allocation here.

The inferred type is alloc's InPlaceDrop<SignedWire>. This distinguishes
the prefix from the guard that also owns the allocation at 0x1768aa0.
That guard uses another compiler copy of the element drop. This comparison
follows only the exact symbol referenced twice by the prefix. Its 637-byte
function matches 605/605 non-relocation bytes at 0x1768cd0. The four signed
jump-table entries at 0x481360 agree with the object section addends.
The element drop serves as a control with no additional credit.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0 ThinLTO, binutils 2.42 and
pyelftools 0.33. Run from the repository root with the locked crates cached.

```sh
p=research/work-items/RE-011-node115-evm-signed-list-1768fe0
q=research/work-items/RE-011-node115-evm-signed-prefix-1768f50
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/list/target
python3 "$q/verify.py" --rebuild
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Proof of change: The old IndexMap candidate used 152-byte elements and
matched 114/135 raw bytes. Differences at offsets 24, 57, 58, 104 and 105
survived its relocation mask. The [committed Rust source](../RE-011-node115-evm-signed-list-1768fe0/lib.rs)
now yields 119/135 raw and 119/119 equal outside the four compiler RELA
fields. [Records](records.json) include raw differences, exact symbols,
destinations and table evidence. Only four-byte PLT32, PC32 or GOTPCREL
fields with addend -4 qualify across both functions. Widening the signature
changes the stride. Reversing iteration removes the in-place guard.

Runtime logs: [Offline tests and two builds](offline.log). The verifier
uses the signed list packet's compiler options and ELF helpers. It also
checks the caller's exact recorded symbol and uses the unmodified STT_FUNC
section for prefix.bin. No captured binary ran. Dynamic buffer vtables,
unwind metadata and the full transaction path remain open.
