# RE-001 #3906: is 0x35bfc20 the B-tree key search of the validator vote map?

- Component: foundation (`base` L1Map tree branch). Dependency window: Rust 1.95.0 `alloc`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main ddac55715b.
- Claim: observation for the function and its operands; the type and field names are inherited inferences.

## Reproduce

From the repository root on Linux x86-64, with `work/` available.

```sh
q=research/work-items/RE-001-vote-key-search-35bfc20
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/census.py"                          # stored body against the node, no build
bash "$q/build.sh" vote-key-a && bash "$q/build.sh" vote-key-b
python3 -B "$q/census.py" work/vote-key-a work/vote-key-b
```

rustc and cargo 1.95.0 (59807616e1fa2540724bfbac14d7976d7e4a3860), release profile, thin LTO, overflow checks,
not incremental, v0 symbols, `-Csave-temps`. The probe is compiled and never run. Python 3, pyelftools.
`--write` refreshes `bodies.bin` and `census.json`, `--register` adds the window.

## Evidence

VAs, ends exclusive. The FDE is [0x35bfc20,0x35c0820), 3,072 bytes, no exception table. Both callers are in the L1Map
entry 0x3cc87b0 ([packet](../RE-001-node115-l1map-vote-order/README.md)), at 0x3cc8947 for the root and at 0x3cc8973
for each lower node. The function returns `(rax, rdx)`: 0 with the index of an equal key, or 1 with the edge index.

| Fact | Instruction |
| --- | --- |
| keys start at node offset 0x580, after eleven 128-byte values | `lea r14, [rdi + 0x580]` at 0x35bfc3b |
| node length is the word at 0xd1a | `movzx eax, word [rdi + 0xd1a]` at 0x35bfc42 |
| key size 0xb0 | `imul rax, rax, 0xb0` at 0x35bfc51, `add r14, 0xb0` at 0x35bfdf2 |
| seven vote kinds, table 0x797bfc | `jmp rax` at 0x35bfe44 |
| thirteen outcome operations, table 0x797c18 | `jmp rax` at 0x35bffaa |

## Implementation and comparison

`src/lib.rs` takes `ValidatorL1VoteAction` and its parts unchanged from
[RE-001-node115-alt-vote-ordering](../RE-001-node115-alt-vote-ordering/README.md), whose source was written for other
functions. `src/main.rs` instantiates `BTreeMap::entry` for that key and a 128-byte value. Two more users only steer
inlining and claim nothing about the node: `split_off` keeps `find_key_index` out of line, and an insertion into
`BTreeSet<OutcomeSettlement>` keeps `OutcomeSettlement::cmp` out of line.

Two clean builds agree. 2,997 of 3,072 bytes are equal before any operand is placed, and all 2,984 bytes outside the 22
four-byte operand fields. All 20 switch entries are equal as offsets inside the function. The 11 memcmp operands reach
the memcmp import. The unwind instructions are equal.

Callees, compared with the bodies of the same build:

| Target | Function | Result |
| --- | --- | --- |
| 0x34a3550 | `TemplateInstance::cmp` | 94 bytes, equal |
| 0x35c1e70 | `OutcomeSettlement::cmp` | 381 bytes, equal |
| 0x35c1ff0 | `Template::cmp`, three calls | 458 bytes, equal |
| 0x35c21c0 | `OutcomeArgs::cmp` | 265 bytes, equal |
| 0x34aef20 | slice comparison of `TemplateInstance` | 181 bytes, equal |
| 0x3d1af20 | `L1Map<Text, Text>::cmp`, two calls | differs here, 915 against 439; has its own packet |
| 0x38ff720 | set iterator comparison | differs here, 1,850 against 1,914; has its own packet |

Controls: every single-byte change outside the fields and both one-byte shifts are rejected. Without the user of
`OutcomeSettlement::cmp` (`--features control`) the search is 3,468 bytes. The entry packet recorded the same
3,468-byte miss; this answers its open question for the search.

## Limits

One dependency window. The value type is not known beyond its size. Type and field names come from the serializers.
No gate change.
