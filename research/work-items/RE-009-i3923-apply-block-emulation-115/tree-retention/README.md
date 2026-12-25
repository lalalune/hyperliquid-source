# RE-009 #3923 ABCI tree publication across the fifty-row cutoff

Change types: non-ui

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d58d7a61486d5ef39bac032d5ca9012adbbb23ad. Independent MIT Rust in
src/node115-abci/src/apply_block_115.rs and tests/apply_block_emulation_115.rs
in that crate. Unchanged locked dependencies.

## Evidence

target.log records selected ELF VA instructions in both writer FDEs,
all calls, both cursor adapters and the complete reverse cursor. trace.py
also replays tree-write and shallow-tree-split. The post-write checks
at 0x5a03fc1 and 0x5a04711 use unsigned length below 51 to bypass trimming.
On the successful tree path seven cursor calls precede 43 adapter calls.
The non-flat jumps at 0x4e2a4e3 and 0x4e2a533 go to 0x514dc20. Under
the valid reverse walk in RE-009-node115-root-history-tree-retention-rank
the last successful advance gives key N-50 in ascending order. See
0x5a04635..0x5a0464a and the sibling ending at 0x5a04d9a. Both paths
install all four returned words at 0x5a046ba and 0x5a04e0a after cleanup.

Inference for distinct ordered keys and normal helper returns. The strict
prefix excludes the cutoff even on separator equality. Fifty rows exceed
the ring demotion threshold of 31 and cannot fill the minimum height-two
tree of 71. Therefore the surviving tree has height one. The last
iteration of 0x4ca4100..0x4ca449b still repairs the first two leaves.
This is needed for the next insertion even when the logical rows are
unchanged. See adjacent suffix-repair and height-two-split evidence.

## Implementation and comparison

Proof of change: previously write_tree_row stopped before trimming and
split_tracking_suffix discarded counts on height collapse. publish_tree_row
now handles both stages and preserves height-one occupancies. It returns
the previous digest and optional split key as adapter observations.
For 24 six-key leaves, replacement at 166 still trims at 117. The first
leaf keeps one key and merges with the next six and one separator.
The seven surviving leaves hold 44 keys with six internal separators.

Test results and runtime logs: checks.log covers offline synthetic inputs.
differential.rs probes rustc BTreeMap after each write, taking the cutoff
by ascending rank and comparing rows, heights, previous values, cutoffs
and all leaf counts. It starts at every occupied key and vacant gap for
eleven sizes and three orders, then adds 24 maxima per case. controls.sh
tests early retention and an off-by-one reverse rank in isolated copies.

## Reproduce

From the Linux x86-64 repository root:

```sh
d=research/work-items/RE-009-i3923-apply-block-emulation-115/tree-retention
bash "$d/replay.sh"
bash "$d/controls.sh"
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --release --test apply_block_emulation_115
```

No captured execution, compiled comparison, masks, relocation closure,
registration or acceptance gate requested. Initial topology and successful
allocation assumed. Same unsupported growth as tree-write. No unwind,
physical cleanup or automatic engine wiring. Next determine flat write
promotion and the initial tree layout when a ring becomes a tree.
