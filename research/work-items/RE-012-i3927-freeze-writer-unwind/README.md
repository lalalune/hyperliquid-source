# RE-012 #3927 | Reply ownership during freeze writer unwind

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All offsets below are relative to the 2,248-byte FDE at `0x4fcb590`.
Only the independently authored Rust probe is compiled. The node is read as data.

## Who owns the replies when a destructor fails?

At +0x205 the writer calls 0x56186c0. At +0x20a through +0x225 it copies
24 bytes from the apply result at rsp+0xc8 to rsp+0x20. The exception
table distinguishes a failure of apply from one after the copy.

| Faulting call | Landing pad | First cleanup |
| --- | --- | --- |
| +0x205 apply | +0x7b5 | Jump to exclusive unlock |
| +0x24f receipt head | +0x80a | Drop the current reply at item +240 |
| +0x262 receipt reply | +0x821 | Advance past the current item |
| +0x290 history | +0x7ad | Drop the optional saved value at rsp+0x128 |
| +0x69b initialization or +0x754 assertion | +0x885 | Drop the moved vector at rsp+0x20 |

After a receipt failure the loop at +0x82b drops the remaining 360-byte
items. With nonzero capacity the writer frees the allocation, then calls
the history and saved-value helpers. **The jump at +0x87d reaches +0x888.**
It passes the saved vector header to 0x4f2fd70 at +0x88d, before the
locked compare-exchange at +0x89e. The slow path at +0x8ad passes the
same lock pointer and zero to 0x5bb35f0. Both paths resume the exception.
Names follow the [ownership probe](../RE-012-i3927-freeze-cleanups/).

The [previous Rust probe](../RE-012-i3927-freeze-writer-layout/) moved
the header from a named local at the end of a nested block. Its +0x884
jump targets +0x899, bypassing the vector drop if destruction of the
remaining fields fails. [ownership.patch](ownership.patch) binds the
field of the temporary directly. The new +0x884 jump targets +0x88f
and the drop at +0x894 receives rsp+0x20. The old build misses that
release in all 36 receipt and history cases. The corrected build agrees
with the node on all 60 initial failures and 188 nested failures.

## Comparison boundaries

[verify.py](verify.py) decodes all 46 calls in order, resolves node direct
and GOT destinations and checks each object's call kind, relocation and
exception protection. The 70 relocation identities are checked against
the layout probe, ignoring only private ThinLTO suffixes and comparing
offsets separately at call operands. The earlier 13 helper comparisons
are replayed. The Rust rebuild must reproduce all 13 unchanged.

Starting at the apply call, the offline evaluator supplies synthetic
results with 0, 1, 2 or 4 receipts and two spare slots. Each iteration
injects one exceptional edge by reading the actual call-site table.
It checks the pointer and size arguments, exception identity, both lock
outcomes and call order. An additional failure at each eligible cleanup
call must select the negative filter and reach panic_in_cleanup. The
evaluator checks the lock prefix and models a single atomic step with
no competing thread. For initialization and assertion failures it jumps
from history completion to the faulting call. It checks the normal
return separately against all 168 prior projections with a distinct
three-word reply header.

[cases.jsonl](cases.jsonl) contains the failing operation, item count,
zero-based occurrence, slow-unlock flag, shared node and corrected trace,
old trace, and the second failures checked on that path. Each nested
trace stops at the listed operation followed by abort. The callee bodies,
allocator, personality implementation and actual exception propagation
remain outside this simulation. It does not establish that each fault
occurs in production.

[writer.json](writer.json) preserves unplaced Rust bytes, fields and
unwind records. The new object has 2,255 bytes against 2,248. Range,
CFA and exception table bytes still differ. No masks, byte credit,
ownership reassignment or gate changes.

## Evidence

Change types: non-ui

Test results: Linux x86-64 on base `3a0ac16141316abe7f5ae942cc84767ad7d15972`
with this packet and its test. See [offline.log](offline.log) for commands,
tool versions and the separate repository verification failure.

Proof of change: [The side-by-side traces](cases.jsonl) retain the old
missing release. [The regression tests](../../../tests/test_node_runtime_freeze_writer_unwind_115.py)
also change the branch, slot, stride, free, lock, symbol and landing pad.

Runtime logs: [Redacted offline checks](offline.log). Reproduce from the
repository root with the locked dependencies used by the ownership probe.

```sh
p=research/work-items/RE-012-i3927-freeze-writer-unwind
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py --only test_node_runtime_freeze_writer_unwind_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Omit `--rebuild` to use the saved object. Use `--write` to regenerate
the object record and traces from the three offline builds.
