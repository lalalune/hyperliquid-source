# RE-006 #3915 · #115 first missing key from the six-word producer

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `9cfee5563a55e8444c160e61a720e639ebd844e3`. Packet only.

## Observations

[Prior cursor evidence](../RE-006-node115-cursor-search/README.md) stops at
caller A's argument. The new upstream binding starts two calls earlier.
In [path.txt](path.txt), let B be entry RDI at 0x274f9d0, saved in R12.
Assume normal return from 0x3d6f260 and SysV callee saves. At 0x274fa3e
the comparison computes zero minus the qword at B+0x378. JNO skips the
wrapper except for 0x8000000000000000, the sole signed overflow case.
The length is reloaded after the earlier call. At 0x274fa89 RSI points
to the following stack record. The wrapper at 0x2cfc8c0 copies all three
16-byte lanes in order to its own stack and forwards that copy in RSI
at 0x2cfc8f0 to 0x23795c0.

| Record offset | Producer value | First scan use |
|---|---|---|
| 0 | B | load group qword at B+0x50 |
| 8 | 0 | initial index |
| 0x10 | qword at B+0x10 | exclusive end |
| 0x18 | B+0x4c8 | root at B+0x4c8, height at B+0x4d0 |
| 0x20 | B | first miss helper RDI |
| 0x28 | address of producer stack double | loaded into R14 on miss |

The double comes from 0x451c00 indexed by entry SIL equal to 2
(1.5 if equal, otherwise 1.0). Its later effects are outside this slice.
The first loop checks unsigned group × 10000 then addition of index
before testing root. For a nonzero root the call at 0x2379648 passes
the key by address in RCX and output in RDI to 0x1d65920. Zero flag
increments the index. Empty range or exhaustion writes (0,8,0).
Null root and nonzero flag converge at 0x237967f. IMUL and ADD there
recreate the checked key in RSI. The call at 0x2379697 uses slot
0x64e5088 whose unique RELA writer resolves to 0x447fac0. That helper
rechecks the same tag and on overflow compares the high product of
key × 0x346dc5d63886594b shifted right 11 with the same B+0x50 field.

## Interpretation and limits

This binds the set to a specific enclosing object and connects skipped
keys to the first missing key passed to a metadata helper. The existing
[oracle](../RE-001-node115-loc-edge-2379aff/README.md) and
[perp_meta](../RE-001-node115-loc-edge-447fe81/README.md) location edges
support that interpretation. No concrete Rust owner type or book mutation
is established. The directory nesting supplies no parent Cargo dependency.
The dependency-free child at `src/node115-priority-three/cursor-search`
is the shared logical search. Here scan.rs is a packet-only test adapter
for stable readable inputs and valid trees. InvalidTree is a local refusal.
No native execution, second loop, helper result, allocation, panic behavior,
full transition, binary equality, new membership or gate credit is claimed.
Coordinator candidates for further caller mapping are 0x274f9d0 and
0x2cfc8c0. Neither has an implementation comparison here.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32, rustc 1.95.0. From repository root run

```sh
p=research/work-items/RE-006-node115-nested-orderbook-030-proof
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: verify.py reads actual PC-relative FDEs and CIE encodings,
linearly decodes five complete extents and compares 165 selected instructions
including operands to the reviewed disassembly. Local branch destinations
must be instruction starts. This checks selected CFG edges without claiming
all decoded bytes reachable. Two in-memory changes after authentication
shift the handle to the height field and invert the miss predicate.
Both still decode and fail the same path comparison. The Rust tests link
the unmodified child and exercise tag bypass, empty range, multiplication
overflow, null root, leaf and internal hits, height sensitivity and first
gap. Addition overflow is outside the fixtures.

Runtime logs: [offline.log](offline.log) records the command above including
both rejected changes and two passing tests. Only own Rust ran.
