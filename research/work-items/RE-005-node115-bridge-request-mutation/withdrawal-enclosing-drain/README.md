# RE-005 #3917 bridge withdrawal tree cleanup

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 85ba1dc827cd861e1cd496be9eba2b1aa2eef75d. From repository root

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-enclosing-drain
RUSTUP_TOOLCHAIN=1.95.0 python3 "$d/replay.py" >/tmp/drain.log && cmp /tmp/drain.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: take_tree_result previously projected the first selection only. WithdrawalRows::take_tree_with_cleanup in src/bridge/src/state.rs now repeats selection and consumes all values and nodes, sharing both descriptor drops with flat rows.
- Test results: 44 locked offline bridge tests per profile including src/bridge/tests/withdrawal_tree_lookup.rs. Both debug and release reproduce all 157 and 86 callback pairs from a separate cursor calculation. Replay rejects 50 additional single-bit edits. Base make verify passed, catalogue-check reported stale README.md.
- Runtime logs: offline.log gives source and lock hashes, versions, instruction bytes, FDEs and traces. Static only. Earlier source hashes remain historical. Replay runs sibling withdrawal-tree-descent with current inputs.

## Observations and inference

ELF text file offsets equal VA minus 4096. The wrappers called at
0x44d7e54 and 0x44d7ea4 copy the unchanged removed image, retest its
low bit and on even tags repeat the search via 0x368a2bd or inline
0x3689c54. Successful repeated empty selections drop a zero-root
temporary at 0x368a439 or 0x3689e72. See withdrawal-selection for
wrapper listings. Both odd tags and misses still reach destruction.

0x393cba0 and 0x393b100 call 0x39061a0 to obtain node and index,
then scale by 64. First and second flat strides are 104 and 72 on
the first side, 32 and zero on the second. The latter branches back
at 0x393b3d6. Tree leaves use 0x488/0x328 and 0x170/0x10 respectively.
The shared iterator decrements remaining at +64, walks left via +0x430,
and on exhaustion reads parent +0x420 and index +0x428 before release.
Index below parent count returns that separator and saves the leftmost
position in its right subtree. Remaining zero releases the final chain
through root with sizes 0x430 and 0x490. Calls resolve through 0x64df4a0.
This implies in-order pair destruction interleaved with postorder node
release. The fixture uses 71 keys, including both levels of separators.

Assume valid disjoint images, accurate lengths and sorted keys.
Corrupt parent, index, edge, count and length stops are local checks.
Selected Nonempty and NoVoter stop before releases. No unwind, allocator
internals, runtime comparison, masks or identity claim. All three
dependency VAs already occur in the registry. No gate requested.
Next connect both sides to the caller's finished withdrawal write.
