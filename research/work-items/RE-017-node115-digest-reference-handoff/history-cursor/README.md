# RE-009 #3923 ABCI history cursor construction

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 90b70f73050140740ae78e2f823fa097fc50a066. Static ELF VAs.

## Reproduce

Repository root with work/ present, Python 3.12.3 with assertions,
Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0. Compile only.
Never link the layout allocator. No dependencies added.

    set -eo pipefail
    q=research/work-items/RE-017-node115-digest-reference-handoff/history-cursor
    rustfmt --check "$q/probe.rs"
    python3 -B "$q/check.py" | diff -u "$q/results.log" -

## Evidence

Change types: non-ui

Runtime logs: results.log includes versions, command, concatenated
source hash, complete object text and relocations of both functions,
target FDE hashes, visited bytes, ordered result hashes and controls.
The replay uses demotion-drain's authenticated ELF reader and
tree-exhaustion's operand decoder. probe.rs follows history-iterators
and tree-advance layout.rs in that order.

Proof of change: tree-remainder supplied partially consumed cursors.
Here the two drains at 0x5252bc0 and 0x52546f0 and guards at
0x51c0b00 and 0x51c0e20 each request a row from 0x51e32b0.
For a returned node and index the overflow test at +0xd0 selects
the tree only for 2^63 at node + 96 + 72 * index. The descriptor
passed to 0x52505f0 at +0xa5 contains two copies of (1,0,root,height)
followed by count, including for an allocated empty root. For null
root only offsets 0,32,64 receive zeros. None in the trace denotes
an unwritten cell. No consumed front or back is supplied here.
Other words tested select the deque argument at +0xde. The adjacent
2^63+1 is a branch control, with no valid deque claim.

## Implementation and comparison

Test results: both O2 ThinLTO builds agree on extracted records.
Each of six bodies gives the same 110 results across all eleven
indices, four non-tree words and six root cases. 34 single-bit
controls fail. Rust uses a u64 key and a 72-byte value with an
opaque 40-byte suffix as a layout hypothesis. The Rust guard loads
the iterator through its argument, whereas both target guards take
it directly. The Rust callers inline the inner loop. Their +0xe6
PLT32 references match the advance wrapper's dying_next section.
Comparison stops at this first call with the descriptor in rsi,
versus rdi at the target owner call. No byte masks or equality
credit. Owner extents are 343 vs 336 and guards 314 vs 317.

## Results and limitations

Static typed cells from after stack allocation, abstract first outer
return and caller-saved clobbers. No real allocation, unwinding,
node execution or type recovery. Existing foundation harness-rematch-05
entries cover all four. No registration or gate requested.
Next check the 0x51e32b0 return layout and transitions against the
same Rust history type across successive outer rows.
