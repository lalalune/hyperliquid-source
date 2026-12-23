# RE-011 #3918 · Account and persistent slot lookups on journal rollback

HyperEVM, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2329d71f72b7e65529ac311d4ec4368fafdfe2e9`. All addresses are ELF VAs.

## Reproduce

Reused the two locked ThinLTO builds from [dispatch](../entry-dispatch-3918/)
and the [edge comparison](../transient-remove-3918/). Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0 (59807616e).
From the repository root with the parent Cargo.lock dependencies cached,
build into separate fresh directories. Only static ELF reads follow.

```bash
p=research/work-items/RE-011-node115-journal-checkpoint-revert/persistent-lookups-3918
for out in work/i3918build work/i3918b; do
  CARGO_TARGET_DIR="$PWD/$out" cargo +1.95.0 rustc --offline --release --locked \
    --manifest-path "$p/../harness/Cargo.toml" --bin re11_journal_revert_115 -- -Csave-temps
done
python3 -B "$p/lookup.py" work/i3918build work/i3918b > work/lookup3918.json
diff -u "$p/results.json" work/lookup3918.json
```

## Evidence and implementation

Before this comparison the dispatch packet paired 15 Rust panic locations
by relocation offset. It did not prove which lookup failures lead to them.
Start from every get_mut relocation in the compiler's JournalEntry::revert
(0x5be3400..0x5be3b49). Bind each direct call to a linked symbol and
its complete target FDE. Account and slot roles follow the nested calls
in tags 9 and 8, where the first result becomes the second map argument.

| Role | FDE, exclusive end | Calls | Raw equal |
|---|---|---:|---:|
| Account | 0x5be2230..0x5be2344 | 13 | 273/276 |
| Slot | 0x5be2350..0x5be245e | 2 | 267/270 |

Decode the RAX null test in both links and #115. Fourteen JE branches
target failure directly. The JNE after 0x5be351b falls through on failure
to 0x5be3529. Consume each location once, following its LEA and indirect
call. All 15 resolve through 0x64df830 to 0x1680c10. Both links identify
core::option::unwrap_failed. Slot warming undo at 0x5be3577 leads to
entry.rs line 398 column 22 on missing storage. Value undo at 0x5be3955
leads to line 411 column 22. These paths assume journal consistency.

## Results and limitations

[Raw output](results.json) includes per-site test and failure bytes, compiler
symbols, target and object bodies and hashes. Both builds agree. The two
four-byte GOTPCREL fields at +17 share 0x64dfa78 → 0x64ffe90. Outside them
538/538 bytes agree. Binding those slots at target layout gives 546/546
versus 540/546 raw. All 538 literal flips, two omissions and 64 shifts fail.
All 15 deliberately exchanged lookup calls pass the caller's ordinary
relocation and TLS relaxation comparison but fail endpoint equality.

Both helpers are registered in dep-vendored-crates-01. Record the caller
edges without adding windows or raising gates. Link layout and hashes may
vary by environment. Panic implementation identity, other caller fields,
runtime state and integrated execution remain open. Next bind the nonzero
transient restoration insert and its inner reserve callback.
