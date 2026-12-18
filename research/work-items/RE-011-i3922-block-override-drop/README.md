# RE-011 #3922 · How does eth_call dispose of an unpacked block override?

Component evm-rpc. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3dc4885888. Static only, MIT. One dependency comparison, no gate change.

## Evidence

- Change types: non-ui
- Proof of change: [records.json](records.json) binds the whole drop FDE, four raw differences, two helper comparisons and adapter call sites. [drop.bin](drop.bin) is the unplaced compiler body.
- Test results: Two fresh rustc runs agree. The same-size layout control, size-changing layout control, opcode change, shortened FDE, four individually removed fields, four redirected operands and inverted adapter tests all fail the corresponding checks.
- Runtime logs: [offline.log](offline.log) records the static comparison. Neither the captured binaries nor the probes were run.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and binutils 2.42. From the repository root with work/
available. No network, linking or external crate dependencies.

```sh
set -e
d=research/work-items/RE-011-i3922-block-override-drop
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/rebuild.py" >work/override.log
cmp "$d/offline.log" work/override.log
for p in 29f3540:29f3607 2a098b0:2a0acb9 29e20e0:29e21b7 2444fa0:244534a; do
  objdump -d -Mintel --start-address=0x${p%:*} --stop-address=0x${p#*:} artifacts/node/115/hl-node
done
```

[rebuild.py](rebuild.py) adds a function pointer to
`std::mem::drop::<Box<BlockOverrides>>` at the entry of the MIT
[call cancellation model](../RE-011-i3922-call-cancellation/app.rs).
That model has 24 opaque words, an optional BTreeMap from u64 to
32 bytes, and eleven trailing words. The allocator boundary is unchanged.
The script records source hashes and the full rustc invocation. It uses
four codegen units, ThinLTO, overflow checks, inline threshold 225 and
cold callsite threshold 15. Use --write for the records and compiler
body and --register for the evm-rpc shard upsert.

## Observations

All addresses are ELF VAs, ends exclusive. The two worker calls at
0x2a4ddd1 and 0x2a4e0af select 0x2a098b0..0x2a0acb9. Within that adapter
the 0x210-byte copy to rsp+0xcd0 puts the word at offset 0x208 at
rsp+0xed8. The load at 0x2a09b33 puts it in r14. The null branch at
0x2a09bbf skips the payload reads and the normal 0x138-byte free at
0x2a0a327. The other branch reads four words beginning at +0xc0.
The unwind paths distinguish two cleanup targets.

* 0x2a0aca6 passes the saved word to 0x29e20e0, which tests for absence.
* 0x2a0ac19 passes r14 to 0x29f3540, which reads +0xc0 without checking
  the input pointer. A second unwind goes to 0x2a0acb3. The earlier
  check at 0x2a0ac0a requires both nonzero r14 and a set low bit at
  rsp+0x2c. The store at 0x2a09bbb sets that bit on **null** r14.
  On paths retaining both values the test therefore skips the call.
  The landing pad at 0x2a0ab5d jumps to 0x2a0ab96. That block clears
  the flag before freeing 0x138 bytes through the same allocator slot.
  The drain loop at 0x2a0ab80 also falls through to that clear.
  These are static branch conditions. The direct xref alone does not
  establish a feasible execution of the guarded drop.

## Comparison and limits

0x29f3540..0x29f3607 has FDE 0x1167b38, CIE 0x103d604 and LSDA
0x24d964. CFA and exception bytes agree, including the cleanup at
+172 for the drain loop. There is one relocation-qualified comparison,
zero raw-equal bodies and zero unmatched bodies in this one-FDE scope.
183/199 bytes agree raw, 183/183 outside four 4-byte RELA displacements.
All addends are -4. The checker verifies target-informed placement.

| Offset | Type | Reference |
| ---: | --- | --- |
| 135 | PLT32 | 0x2444fa0, cross-unit iterator symbol |
| 168, 187 | GOTPCREL | 0x64df4a0 to 0x635de30, sized free on normal exit and unwind |
| 195 | PLT32 | 0x63f0a50, _Unwind_Resume via JUMP_SLOT 0x64ee178 |

Moving the tree by one word while preserving allocation size changes
bytes 15, 25, 37 and 44. Adding a word without shortening the tail
also changes both size immediates at 148 and 176. Both controls retain
199-byte code extents. The optional box and iterator witnesses already
have registrations and receive no credit here. The iterator CFA retains
four more trailing DW_CFA_nop bytes in the object. The argument layout
does not uniquely identify private Rust types. Allocator internals,
indirect aliases, complete adapter control flow, linked unwind layout
and component identity remain open. Next compare the other adapter
cleanup at 0x29f4eb0, also reached from 0x2a07040.
