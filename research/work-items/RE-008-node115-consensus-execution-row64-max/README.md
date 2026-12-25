# RE-008 · Execution-state maximum over 64-byte rows

Issue #3926. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and offline compilation only. The node binary is never run.

## Evidence

Change types: non-ui

Proof of change: the execution-state routine at 0x4dfe6d0 (it cites
`node/src/consensus/execution_state.rs:128`) calls two comparators. The
[32-byte row packet](../RE-008-node115-consensus-high-execution-set-max/README.md)
covers the first one (0x53d7b00) and left the second, called at 0x4dff456, open.
This packet covers that second comparator, 0x53d7bf0..0x53d7cf4 (260 B).

Observations from #115:

- The caller loop passes a context pointer and two pointers to row pointers,
  keeps the later row when the result is less or equal (`test al,al; cmovle`),
  advances 0x40 bytes and stores the leading word of the selected row at +0x2d8.
- The comparator orders the unsigned word at +0 first, then calls 0x4e034f0 on
  +8 (registered as `L1Map<32B entry> Ord::cmp`, RE-001 wave 2), then builds two
  B-tree iterators from the root, height and length at +0x28/+0x30/+0x38 and calls
  0x51c88a0 (registered as `btree::map::Iter<[u8; 20], SetValZST>::cmp_by`).

Inference: the row is a 64-byte type ordered by `(u64, L1Map<_, _>` with 32-byte
entries, `BTreeSet<[u8; 20]>)`, compared through `Iterator::max_by` with a
comparator that takes a context and `&&Row`. The rebuild models it as a
`#[derive(Ord)]` `#[repr(C)]` tuple struct. A plain tuple or a default-layout
struct puts the L1Map (largest niche) at offset 0 and the word at +0x20, which
does not match. The original type name, whether it is `repr(C)`, and the key and
value types of the L1Map are unknown; only the 32-byte entry stride is
established by the callee.

| Body | Rebuild | Node #115 | Raw equal | Equal outside fields |
| --- | --- | --- | ---: | ---: |
| compare_rows64 | 0x2efc0 | 0x53d7bf0..0x53d7cf4 | 253/260 | 252/252 |

The only differing bytes are inside the two 4-byte `R_X86_64_PLT32` call fields:

| Offset | Rebuild destination (symbol) | Node #115 destination (registered window) |
| ---: | --- | --- |
| 44 | `L1Map<u8, S32>::cmp` (32-byte entries) | 0x4e034f0 `node115-i3914-l1map-cmp-4e034f0` |
| 245 | `Iter<[u8; 20], SetValZST>::cmp_by` | 0x51c88a0 `node115-rsc-51c88a0` |

The verifier reads both fields from `.rela.text` of the rebuild, resolves them to
the named symbols, decodes both E8 calls in both images and checks that the two
callee windows are registered at those addresses with those extents. No #115 byte
is copied into the rebuilt body. The callee bodies are not claimed here.

Build conditions: rustc 1.95.0, edition 2021, opt-level 3, overflow checks,
ThinLTO, v0 symbols, tikv-jemallocator 0.6.0 from the vendored lock, a single
binary crate with four codegen units. The 32-byte comparator and collection
instantiations of the earlier packet are kept as company. Observed while
building (exploratory, not part of offline.log): with the model in a library crate
the L1Map instance is exported and called through the GOT (6-byte `call [rip]`),
and with one or two codegen units in the binary crate both comparators shrink to
small stubs; three and four units give the 260-byte body.

Test results: two fresh offline builds agree; all 520 single-bit corruptions
of either body are rejected; the unit test also rejects a wrong relocation kind,
either wrong destination and a changed caller condition or stride. Two Rust
tests check the 64-byte layout (word at 0, map at 8, set at 0x28) and the order
word, then map, then set.

Runtime logs: [Offline verification](offline.log).

```sh
P=research/work-items/RE-008-node115-consensus-execution-row64-max
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests/test_consensus_execution_row64_max_115.py
export CARGO_TARGET_DIR="$PWD/work/execution-row64-test"
(cd "$P/harness" && CARGO_HOME="$(mktemp -d)" cargo +1.95.0 test --offline --locked)
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Open: the enclosing execution-state routine 0x4dfe6d0, the real row type name,
unwind equivalence (left to the bulk unwind run) and component identity.
