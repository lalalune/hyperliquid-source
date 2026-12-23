# RE-011 #3918 · Transient storage removal during rollback

HyperEVM, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c`. Static ELF VAs, exclusive ends.

## Reproduce

Use the two offline locked release builds from [dispatch](../entry-dispatch-3918/README.md)
with the same parent harness and Cargo.lock. This replay reuses those saved
ThinLTO objects and links. Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (59807616e). From repository root, no executable under test runs.

```bash
p=research/work-items/RE-011-node115-journal-checkpoint-revert/transient-remove-3918
for out in work/i3918build work/i3918b; do
  CARGO_TARGET_DIR="$PWD/$out" cargo +1.95.0 rustc --offline --release --locked \
    --manifest-path "$p/../harness/Cargo.toml" --bin re11_journal_revert_115 -- -Csave-temps
done
python3 -B "$p/edges.py" work/i3918build work/i3918b > work/rem3918.json
diff -u "$p/results.json" work/rem3918.json
```

## Evidence and comparison

The earlier batch 8 label CacheState::storage conflicts with the linked
revm_state::types::TransientStorage::remove_value symbol and the tag 10
zero-value call at 0x5be3a0c (e8 2f f9 ff ff) in JournalEntry::revert.
The [dispatch comparison](../entry-dispatch-3918/) binds the caller.
Follow the actual compiler relocations in both links and compare each
symbol size against a unique target FDE extent. The call reaches the
following subgraph, with raw object matches shown before binding.

| ELF VA | Function | Equal bytes |
|---|---|---|
| 0x5be3340..0x5be33fd | remove_value | 174/189 |
| 0x5be2460..0x5be2560 | get_mut | 253/256 |
| 0x5be2d40..0x5be2dfc | array hash | 188/188 |
| 0x5be1140..0x5be129c | remove_entry | 348/348 |

Three references (caller +1094, remove_value +48, get_mut +17) converge
through GOT 0x64dfa78 on .bss 0x64ffe90. Both links independently identify
GLOBAL_SEED_STORAGE. No runtime seed value inferred. Four direct calls
including the caller and all three GOT operands are checked. The caller
uses the parent TLS relaxation check and only two selected fields here.

## Results and limitations

[Raw results](results.json) retain both byte streams for the four children,
field values, linked hashes and controls. Both builds agree. Raw 963/981,
961/961 outside five four-byte fields. Writing S + A - P for each call
or GOT slot at the observed layout yields 981/981. This conditional layout
comparison assumes the recorded addresses. It does not reproduce linker
placement. All 961 literal flips, five field omissions and 128 shifted
windows fail. Seven displacement flips change the expected endpoints.
Linked hashes and symbol addresses can vary by build environment.

All four windows already exist. Recommend retaining the transient removal
attribution and recording the caller and seed aliases without adding bytes.
No gate requested. Other rollback branches, runtime behavior, unwind identity
and whole-ELF equivalence remain open. Next bind the two distinct mutable
map lookups in the persistent rollback arms.
