# RE-006 #3915: release dispatch retains removed-order storage

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `ecba6d915d88393d5bf94392e687a3c0821e30fc`. Fetched main:
`a3b36188d` (full revision in inputs.json). Component: orderbook.
Static observations and bounded ownership inferences; no implementation,
identity or gate claim. Coordinates are ELF VAs; stack offsets refer to each
wrapper's post-prologue RSP.

## New result and overlap

All four unlink wrappers call accounting-release helpers with scalar order
fields while retaining the removed core's nested allocation pairs for cleanup.
The larger pair retains the core in place through release and tests its tag
after release returns. The smaller pair relocates the core and tests its tag
before release. This resolves the prior cancel-unwind packet's late-slot
question and adds the larger pair's normal/unwind ownership paths.

The callee bodies are prior work: RE-007 `risk-spot-hold-release` identifies
`0x3c0daf0`; `rest-order` identifies `0x4487db0`. RE-010 spot/perpetual
removal packets cover different ordinary-cancellation callers. RE-006
`unlink-append-join` identifies these wrappers but leaves internals open;
`modify-replace-slot-reuse` records slot liveness; `ownership-cancel-unwind`
covers small-pair cleanup. Packet/address searches and fetched-main path
comparison found no new overlap for these release edges. Seed-candidates
contains no address seeds. No inventory/literal interpretation was used.

## Release ABI and original evidence

| Wrapper FDE | Release call | RELATIVE slot → callee | LSDA |
| --- | --- | --- | --- |
| `0x58e1400..0x58e1f34` | `0x58e1dda` | `0x64e5a50 → 0x3c0daf0` | `0x3d6934` |
| `0x58e1f40..0x58e2a74` | `0x58e291a` | same | `0x3d69e0` |
| `0x58e2a80..0x58e36c0` | `0x58e34ee` | `0x64e5a48 → 0x4487db0` | `0x3d6a8c` |
| `0x58e36c0..0x58e4300` | `0x58e412e` | same | `0x3d6b40` |

records.json retains selected original bytes/operands, RELA info/addend/file
offsets, FDE/CIE/LSDA coordinates, complete FDE and callee hashes, selected
exception rows and CFG paths. Decoding starts at each FDE start. Both twins
are independently checked, with offsets differing by 0xb40 (small) or 0xc40
(large). No whole-text xref census is claimed.

Small first wrapper, `0x58e1dba..0x58e1de0`:

- RDI is saved context RBP plus 0x80; RBP was assigned R13 at 0x58e1be2.
- RSI is RBX, saved from incoming RDX (the 20-byte user pointer).
- RDX is [book+0x110]; ECX is the byte at relocated core +0xb2.
- R8 is relocated core +0x90; R9 is R12 loaded from saved result rsp+0x480
  (removed-result base rsp+0x3a0, offset +0xe0).
- The tag-2 branch at 0x58e1d8d bypasses release. On the non-2 path the core
  is relocated to rsp+0xd0. No core/vector pointer is passed as a dedicated
  argument. This does not prove absence of aliases through other objects.

Large first wrapper:

1. Unlink at 0x58e3174 returns at rsp+0x1e0; outer tag 2 exits. Otherwise
   0x110 bytes are copied to rsp+0xa0; core begins at rsp+0xc0.
2. Event-copy publication increments vector length at 0x58e3399. Then core
   tag is saved in RBP; first capacity/pointer at rsp+0xf0/+0xf8 are saved
   to rsp+0x48/+0x78; second pair at rsp+0x118/+0x120 is saved in R15/R12.
   These are core +0x30/+0x38 and +0x58/+0x60. Scalars rsp+0x150/+0x188
   (result +0xb0/+0xe8) are saved to rsp+0x08/+0x28.
3. At 0x58e347f, the high half of unsigned
   [book+0x110] * 0x346dc5d63886594b, shifted right 11, selects an index.
   This is **unsigned division by 10,000 for every u64**. With S=2^75,
   multiplier m and d=10000, dm−S=432 and (2^64−1)*432 < S. Error above
   n/d is strictly less than 1/d and cannot cross the next integer.
   The verifier checks this certificate and rejects adjacent multipliers.
   Unsigned index >= context +0x7d0 branches to bounds failure. Otherwise
   receiver = [context+0x7c8] + index*0x510, under valid native layout.
4. Release receives that receiver in RDI, [book+0x110] in RSI, rsp+0x30
   (copied 20-byte user) in RDX, saved side dword in ECX, and saved scalar
   fields in R8/R9. The side load/store at 0x58e2c47..0x58e2c71 is retained;
   complete earlier-path liveness is not asserted. The selected argument
   setup contains no core/vector ownership transfer.
5. Only after release returns does 0x58e34fe compare saved core tag to 2.
   For non-2, first capacity zero skips deallocation; otherwise saved pointer,
   capacity<<3 and EDX=0 reach slot 0x64df4a0. Second capacity uses signed
   <=0 to skip; otherwise pointer, capacity<<5 and EDX=0 reach that slot.
   Calls rely on SysV preservation of R12/R15. Capacity 0 skips both; 1
   takes both; signed-MIN and all-ones skip only the second guard. These
   describe instruction branches, not valid native allocation sizes.

## CFG and exception ownership

The verifier enumerates normal CFG alternatives from release return to RET,
assuming calls return and retaining both conditional edges. Five paths per
large wrapper (tag-2 exit plus four capacity combinations) and four per small
wrapper give **18 syntactic paths**, not necessarily feasible valid inputs.
All calls on these tails use allocator slot 0x64df4a0.

The first large release belongs to LSDA row
[0x58e3401,0x58e34f4) → 0x58e361a, action 0. The row includes the call's
last byte and excludes its return address. The pad saves the exception,
passes rsp+0xc0 to core destructor 0x5957f70, then calls _Unwind_Resume.
The second large row/pad is independently checked. Small release pads pass
relocated rsp+0xd0. All four paths contain exactly core-drop then resume.
Thus both families retain local cleanup responsibility if release unwinds.
This does not reverse earlier unlink/event publication or establish rollback.

## Replay, controls and limitations

From the repository root on Linux x86-64:

```sh
python3 -B research/work-items/RE-006-i3915-orderbook-ownership-release-dispatch/verify.py
(cd research/work-items/RE-006-i3915-orderbook-ownership-release-dispatch && sha256sum -c MANIFEST.sha256)
make -j2 doctor verify > work/worker21-release-final-doctor-verify.log 2>&1
```

Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42. Support parser hashes are in
inputs.json. --capture regenerates observations; ordinary replay is read-only.
No captured execution/emulation, Rust build, normalization, literal analysis,
or source-byte comparison. Implementation/compiled comparison: not measured.

checks.json records 1,514 selected bytes, 18 normal CFG paths, four unwind
paths, 310 single-byte mutations changing retained decoded instructions,
two changed release relocation addends rejected, LSDA boundary controls,
and the full-u64 division certificate. Instruction controls establish decode
sensitivity, not an independent runtime oracle. Digest checks are separate.
Initial capture rejected a prologue endpoint inside an instruction; correcting
it to 0x58e2ab6 made capture/replay pass. A local-controller heredoc write
failed with no space left on device; quoted ./run transport resolved it.

Initial make -j2 doctor verify passed. Final logs are under work as above.
Full suite/catalogue are assigned to the coordinator. No gate changes.
Open: complete earlier-path dataflow/alias freedom, callee/helper closure,
personality behavior, rollback, and whole-wrapper identity. Next question:
result-builder borrow/clone behavior before publication (0x58eb380 and twin).
