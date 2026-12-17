# RE-005 #3917 bridge finished withdrawal promotion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 01cb3b58f01b8470d170035377fb4663a18b0d4f.

## Reproduce

From the root with Python 3, Capstone, GNU readelf and rustc 1.95.0 run

~~~sh
p=research/work-items/RE-005-node115-bridge-request-mutation/finished-tree-promotion
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

The replay includes finished-ring-growth and its earlier caller checks.
The log records current source hashes and exact locked offline Cargo commands.
Later unrelated test additions can change suite totals.

## Observations and inference

All addresses are ELF VAs (.text file offset VA minus 4096). At 0x44d7edd
the finished write precedes publication of the 32-byte payload and 0x1a2
tag. In 0x3ce0ac0, only a nonzero lookup result and unsigned length >=64
take 0x3ce0c7a. The old four words move to the stack, leaving 0,8,0,0.
0x388e480 calls 0x3dcc650, which allocates len*48 and traverses the
two ring spans. For 64 rows, slot 0x64e9218 resolves to the registered
driftsort_main at 0x36f06c0. The initial leaf is 496 bytes. The call
at 0x388e55c passes root/height, an iterator ending at base+48*len
and a count to 0x35997e0. Its 0x3655ac0 helper compares adjacent keys.
The bulk_push attribution follows node115-rsc-35997e0, a partial match.
Valid inputs are already sorted and unique.

0x3ce0e16 installs the high-bit sentinel and root/height/count. The
new key goes through the same search as a subsequent tree update.
Node length is u16 at +494. Compare 20 bytes at +8 via memcmp then
unsigned u64 at +0, stride 32. Advance the value cursor from +348 by
12 before testing equality. A hit exchanges 4+8 bytes at 0x3ce0f46.
On absence descend via +496+8*rank until height zero. The vacant call
at 0x3ce0fbd reaches registered insert_entry 0x37072c0 and, on the
nonempty path, insert_recursing 0x35158a0. Count increments at 0x37073bc.
Only the low previous-result dword clears at 0x3ce0fe8.

## Evidence

- Change types: non-ui
- Proof of change: src/bridge/src/state.rs previously stopped at ConvertToTree.
  It now consumes the wrapped rows into an owned BTreeMap and continues.
  src/bridge/tests/withdrawal_followups.rs observes both prior removals,
  four releases, 65 finished rows and payload publication in one call.
- Test results: 53 tests per profile. src/bridge/tests/finished_flat.rs
  runs 3 capacities x 64 prefix lengths x 65 ranks, replaces every key,
  inserts three further keys and checks untouched bytes. Twelve mutated
  instruction checks fail as expected. No historical evidence changed.
- Runtime logs: offline.log contains focused disassembly, FDEs, test
  summaries and reconstructed traces only. No captured execution.

## Limits

Logical projection only. The tree repeats keys for borrowed row iteration.
Head and capacity expose remaining flat storage only. The insert-only
API cannot reach tree length below 32. No native allocation, padding,
unwind, malformed descriptor, value validity or compiled identity claim.
No masks or gate requested. Next close bulk_push's unresolved references.
