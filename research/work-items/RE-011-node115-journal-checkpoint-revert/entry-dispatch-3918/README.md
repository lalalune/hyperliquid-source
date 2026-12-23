# RE-011 #3918 · JournalEntry rollback dispatch and data

HyperEVM, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static ELF VAs, exclusive ends.
This follows the [checkpoint comparison](../README.md) using its MIT harness,
locked revm-context 41.0.0 dependency graph, compiler capture and FDE reader.

## Reproduce

Run from the repository root on Linux x86-64 with the parent packet's
Python dependencies and rustc 1.95.0. The first build populated the Cargo
cache from the official registry. With the locked crates cached, use two
fresh target directories. Neither linked executable is invoked.

```bash
p=research/work-items/RE-011-node115-journal-checkpoint-revert/entry-dispatch-3918
for out in work/i3918build work/i3918b; do
  CARGO_TARGET_DIR="$PWD/$out" cargo +1.95.0 rustc --offline --release --locked \
    --manifest-path "$p/../harness/Cargo.toml" --bin re11_journal_revert_115 -- -Csave-temps
done
python3 "$p/replay.py" work/i3918build work/i3918b > work/dispatch3918.json
diff -u "$p/results.json" work/dispatch3918.json
```

## Evidence

The checkpoint call through GOT 0x64e6d68 reaches 0x5be3400..0x5be3b49.
The parent compared this entire FDE outside recorded fields and the checked
12-byte TLS relaxation. That comparison alone permits arbitrary changes to
the jump table. The mapped inventory calls this body evm_owned. The compiler
symbol and linked data support dependency attribution to revm-context-interface.

## Implementation and comparison

Read the linked symbol from each unstripped harness and require the post-ThinLTO
bytes and relocation geometry to agree with the parent capture. Use signed PC32
fields with their actual addends to recover each data base. At +26 the field
in the RIP-relative LEA names the base for twelve signed dwords. Compare every
destination relative to its own function start and require an instruction
boundary in #115. Flip one bit per table entry independently. Compare the
32-byte constant through both references (addends +12 and -4). For each panic
location follow the dynamic relative relocation, require the entry.rs path
suffix and compare line and column exactly. File path prefixes and lengths
vary between build installations. Only hashes of those paths are recorded.

## Results and limitations

All 12 entries at 0x942248 agree, including storage change (8 → 0x5be3915),
slot warming (9 → 0x5be3536) and transient rollback (10 → 0x5be372b).
All 12 one-bit table corruptions differ. All 15 line/column pairs agree
and differ when swapped. Both constant references resolve to 0x4585a0.
`results.json` contains the linked and target table bytes, dispatch prefix,
location records, two object comparisons and the common results of both builds.
Linked addresses, source-path hashes and linked body hashes are local layout
observations. A different build root or linker may change them.

No new aligned window requested. The shared comparator lacks the parent's
TLSLD relaxation. Calls, foldhash data, remaining dynamic relocations, runtime
state and whole-ELF identity remain outside this data check. Next, follow
tag 10's zero-value call at 0x5be3a0c through its compiler relocation.
