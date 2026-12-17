# RE-012 #3911 | Which delay survives a rendered name collision?

Transport, Linux x86-64 node #115, ELF virtual addresses.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 016ecc764dbf4951b64fbe938efef13ec4246e26 returns typed Delays.
[Rendering evidence](../RE-012-node115-lock-report-key/README.md).
This packet starts at rendered rows and leaves src/net-utils unchanged.

## Observed data flow

[Selected instruction bytes and relocations](offline.log) follow the vector
returned at 0x476be55. In 0x477cb30 the first bucket's trailing 16+8 bytes
travel through rsp+0x50/+0x60 into the row after its 24-byte string.
The loop uses rsp+0xf0/+0x100 and stores at stride 48. Both sort dispatches
rejoin at 0x476be78 with the vector header at rsp+8.

* 0x477c6b0 skips lengths below two. At 0x477c71c the first scan compares
  lengths then calls bcmp on equal lengths. On equality, rbx points just
  past the incoming row. Its string capacity and pointer replace the
  preceding pair. The lengths already agree. Stores at 0x477c769 and
  0x477c779 replace all three preceding payload words with the incoming ones.
  If the old capacity is nonzero the old pointer goes to 0x635de30.
* From 0x477c78d, r12 counts retained rows. The next candidate compares
  against slot r12-1. Inequality copies three 16-byte chunks to slot r12
  and increments r12. Equality swaps both rows at 0x477c80b..0x477c83d,
  conditionally releases the displaced string and skips the increment.
  0x477c85f publishes r12. The caller reloads this reduced length before
  choosing 0x476b700 for at most 64 survivors or 0x4765cf0 above 64.

## Interpretation and limits

The last row of each adjacent equal-name run wins, including its string
allocation and entire [delay](../RE-012-node115-lock-profiles/README.md).
Earlier counts, totals and maxima disappear without aggregation. For 2–20
input rows 0x4768da0 compares the common byte prefix then length. The first
shift requires a negative result (0x4768e59 skips on nonnegative), as do
further shifts (0x4768ed6). Thus equal names preserve drain order, even
when separated initially. Drain order gives no chronological or site-type
priority. At 21+ the path via 0x64eb170 → 0x476cbd0 → 0x47865b0 also
compares string bytes. Tie stability across all its helpers remains open.
Here only the final order presented to the deduplicator determines the winner.

## Offline replay from repository root

~~~sh
make index fde-index
p=research/work-items/RE-012-node115-lock-report-collisions
mkdir -p work/coll
bash "$p/replay.sh" > work/coll/recheck.log
diff -u "$p/offline.log" work/coll/recheck.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

GNU objdump starts at indexed FDE starts. The log retains selected rows,
omitting symbol annotations. No byte masks. [Independent Rust](collapse.rs)
accepts an opaque payload. small_report returns the unsupported input length
above 20, a local scope guard. collapse_runs works on already grouped rows
of any size. Four optimized tests pass and reject first-wins, swapping
only keys, swapping only payloads and length-only equality. The key pointer
test distinguishes otherwise identical names.

The std-only rustc 1.95.0 probe builds twice identically. Its 476 bytes
exceed the 450-byte target FDE through ret. For example its deallocation
calls set edx to one where the target clears it. No aligned comparison,
allocator equivalence, backend integration, target execution or gate claim.
Next trace the 0x64eb198 sort helper for large-input ties.
