# RE-011 #3918 · Nonzero transient rollback and reserve selection

HyperEVM (evm), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5e89fd11027b4aa4ed86f58d61920ce5324cdb3e`. Static ELF VAs, exclusive ends.

## Reproduce

Reuse the [two saved builds](../entry-dispatch-3918/README.md) of the parent
locked revm-context 41.0.0 harness. From repository root with cached crates,
rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7:

```bash
p=research/work-items/RE-011-node115-journal-checkpoint-revert/transient-insert-3918
for out in work/i3918build work/i3918b; do
  CARGO_TARGET_DIR="$PWD/$out" cargo +1.95.0 rustc --offline --release --locked \
    --manifest-path "$p/../harness/Cargo.toml" --bin re11_journal_revert_115 -- -Csave-temps
done
python3 -B "$p/insert.py" work/i3918build work/i3918b > work/ins3918.json
diff -u "$p/results.json" work/ins3918.json
```

## Evidence and comparison

The [branch analysis](../../RE-011-node115-transient-journal-restore/) identifies
tag 10. The catalogue used generic dependency copies. Follow actual compiler
symbols from JournalEntry::revert 0x5be3400 fields +969 and +1581 instead.
Check each symbol length against one target FDE, including the two equally
long reserve functions. [Raw bytes, fields and controls](results.json) agree
across both builds. No ELF under test ran.

| VA range | Role from linked path | Raw match | Four-byte fields |
|---|---|---:|---:|
| 0x5be1e70..0x5be1fc5 | address entry | 335/341 | 2 |
| 0x5be1fd0..0x5be222b | storage insert | 593/603 | 3 |
| 0x5be16e0..0x5be1b1b | address reserve via GOT 0x64e6d78 | 1039/1083 | 14 |
| 0x5be12a0..0x5be16db | storage reserve via GOT 0x64ec280 | 1044/1083 | 13 |

Both maps use seed slot 0x64dfa78. The insert shufpd at 0x5be217f uses
a PC32 addend of -5 because the immediate follows the displacement.
Both linked literals and #115 0x450790 contain lanes (0,-1). With immediate
2 the high lane is -1, so psubq at 0x5be218d increments the upper counter
at map +24 while the low lane subtracts the zero-extended byte.

## Results and limitations

3011/3110 raw, 2982/2982 outside compiler fields. Evaluating S+A-P with
observed slots and literal yields 944/944 for the maps. Two caller fields
also agree. Swapping reserve bodies leaves 349 and 345 unmasked differences.
2982 flips, 32 field omissions and 128 window shifts fail. Seven mutated
operands change endpoints. Only selected caller edges were checked here.
Reserve internals remain relocation-qualified. No claim of independent
linker layout, runtime behavior, unwind equality or whole-node identity.
All windows exist. Record these relationships without extra bytes or a
gate change. Next distinguish the two rehash callbacks and their array hashes.
