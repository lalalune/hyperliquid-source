# Select rows in both execution-history trees

HL115-022, RE-008, Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The existing [producer packet](../RE-008-node115-execution-history-producer/README.md) and #6650 establish flat-ring membership. The source crate's tree arm was missing. This change resolves which key and value are presented to the same producer from each tree, including the separators in internal nodes.

| Node-relative field | First history | Second history |
| --- | --- | --- |
| Parent pointer | 0 | 0 |
| Keys, one u64 per slot | 8 | 8 |
| Values | 0x60 + 24 × slot | 0x60 + 72 × slot |
| Parent-edge index (u16) | 0x168 | 0x378 |
| Occupied key count (u16) | 0x16a | 0x37a |
| Child pointers | 0x170 + 8 × edge | 0x380 + 8 × edge |

The iterators at `0x239a110` and `0x239a690` decrement their remaining count, seek the rightmost leaf and return key and value pointers in RAX and RDX. On exhausting a leaf, they ascend using its parent and parent-edge index. At a nonzero edge the preceding separator is an entry. Its left child supplies the next rightmost leaf. With one-based index `e`, `node + 8*e` yields the selected key and `node + 0x60 + (e-1)*stride` yields its value. The offsets imply eleven key and value slots per node.

The producer calls each iterator twice, for bounded and unbounded collection. At `0x2af6789` and `0x2af6b97` an unsigned key at or below the cutoff ends traversal. At `0x2af6b9d` the second history skips a value whose qword at +0x28 is zero, after the cutoff. The Rust API consumes borrowed node bytes and returns borrowed selected values. Its address map only identifies slices supplied by the caller. Input validation covers the path visited.

Reproduce from the repository root with Python 3 and Capstone 5.0.7, plus the pinned target artifact.

```sh
python3 -B research/work-items/RE-008-node115-tree-history-selection/verify.py
cargo test --locked --offline --manifest-path src/node115-execution-history-selection/Cargo.toml
```

The verifier checks indexed ELF function extents and the [instruction operands](instructions.json) in both helpers and their caller. Rust tests use both byte layouts for a two-level tree with internal separators, a skipped wide separator, truncation by declared count, boundary cutoffs, invalid links and an exhausted root. The reference order is supplied independently of the cursor. This establishes membership for valid initialized offline trees. It leaves payload projection, pointer ownership, concurrent mutation and protocol field names open.
