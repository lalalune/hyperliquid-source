# RE-012 #3921 | Vault response order, growth and allocation limits

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base a912c51669d40910d6266515f21d8e7e91be607d.
Only this directory changes. Static offline interpretation plus execution
of an independent Rust probe against src/node115-info-vault-summaries-select.

## Reproduce

Use Linux x86-64, Python 3.12.3 and Rust 1.95.0 (59807616e).
From the repository root first run the two locked offline cargo builds in
[collector-growth](../collector-growth/README.md), preserving the a and b
release trees. Then run the following with one matching rlib in each tree.

```bash
set -e
d=research/work-items/RE-012-node115-vault-summaries-cache-read/collector-boundaries
for i in a b; do
  deps=work/i3921/$i/release/deps
  rustc +1.95.0 --edition=2021 -O -C overflow-checks=on -C lto=thin -L dependency="$deps" --extern vault_summaries_select=$(echo "$deps"/libvault_summaries_select-*.rlib) "$d/observe.rs" -o work/i3921/observe-$i
  work/i3921/observe-$i >work/i3921/rows-$i
done
cmp work/i3921/rows-a work/i3921/rows-b
for i in a b; do
  cmp "$d/rust.txt" work/i3921/rows-$i
  python3 "$d/compare.py" work/i3921/rows-$i >work/i3921/diff-$i
  cmp "$d/offline.log" work/i3921/diff-$i
done
```

## Evidence

- Change types: non-ui
- Test results: Identical traces from two builds. All 108 cases agree on ordered source IDs and capacity. Two changed instructions produce different traces. Three error probes reach their expected call boundaries.
- Proof of change: The existing emulator computes capacity in Python. Here the offline interpreter follows both target reserve functions, with only the underlying allocator modeled on the growth path.
- Runtime logs: rust.txt contains mode, input count, capacity and source indices. offline.log records target FDE hashes, allocation sizes, failure arguments and counterexamples. No captured ELF execution.

## Implementation and comparison

ELF VAs and raw bytes are in the parent's disassembly.llvm.txt for the
collector and selector, and ../collector-growth/comparison.json for the
growth functions. No masks in this behavioral comparison. The reader
checks the digest and four exact FDE boundaries. It interprets the
collector 0x235d840, both calls to next at 0x235d85c and 0x235da10
(destination 0x294ef80), reserve 0x231e050 and finish_grow 0x231dc90.
The parent supplies synthetic heap, malloc, memcpy, unwrap and child
subtree stubs. Realloc via 0x64df588 always moves live storage on success,
copying the smaller of old and new sizes. The error hook via 0x64df498
stops before handle_error. No changes to imported evidence.

Each input is a prefix of 35 records with decreasing timestamps from
u64::MAX, alternating final leader byte, unique vault IDs and four
relationship cases. With no leader the inclusive cutoff keeps index 8
at equality. Changing 73 to 77 at 0x294efb5 loses it. With a specified
leader even indices survive regardless of age. All 35 records retained
require four growth calls. Changing the SIB byte at 0x231e075 from 36
to 76 triples capacity and first disagrees at five records. The Rust
probe separately checks copied fields and name ownership. The target
interpreter checks copied fields and subtree markers independently.
Only ordered IDs and capacities are compared across implementations.

## Results and limitations

On a null fifth-record realloc, the error arguments are (8, 960).
Two additional synthetic metadata cases enter reserve directly without
allocating large buffers. Doubling 38430716820228232 slots still fits
the layout bound at 0x231dcb7 and reaches the failing realloc stub.
One more old slot triggers capacity overflow with alignment zero before
realloc. The unused size register is unspecified. These failure cases
are target observations only.

Base make verify still fails on the unrelated nonce.rs packet digest
under src/node115-agent-erase-state. No registry or gate requested.
The 586 versus 792 collector discrepancy remains. Next compare the
first-record unwind cleanup against the compiled standalone record drop.
No proof of error unwinding, real allocator behavior, B-tree contents
in the target, cache synchronization or serialized response equivalence.
