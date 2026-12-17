# RE-015 #3909 — #115 AwsName in ABCI checkpoint paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044`. Static offline analysis.
Only the independent Rust probe runs. All four constants gates were already accepted.

## Scope and observations

The [denominator audit](../RE-015-node115-constants-denominator/README.md)
excluded the 1,200-byte consumer at 0x5a6dd30 based on a Display pointer.
The [checkpoint study](../RE-017-loader-checkpoint-result-115/README.md)
describes the mode and configuration branches. This packet follows the argument
through both LazyLock paths, reconstructs the formatter adapters and checks the resulting names.

From the [mapped CGU](../RE-015-global-constants-crate-115/README.md)
bounds 0x1772f80..0x1778ad7, live .eh_frame gives 40 FDEs totaling 23,050 bytes
and 333 bytes of INT3 gaps. All 40 have matching catalogue target hashes.
38 belong to constants and two serde_json bodies belong to foundation.
Another 36 compared constants windows outside this span include adjacent Chain::fmt.
Together these give the prior 74 comparisons including dependencies, four normalized only.
This rechecks extents and target hashes. The catalogue supplies prior comparison
status. No new completeness inference follows from this count.

* On the selected normal path through 0x5a6dd30, mode 2 and the root sentinel
  branch away. The first argument comes from 0x154abf0 via 0x64e1050.
  The stamp pair lives at rsp+0xd8. The root is separate from the STATIC_CONFIG
  pointer reached through 0x64e0918.
* At 0x5a6ded4, the zero state at +0x50 falls through. The nonzero branch
  passes the state, vtable 0x6411220 and Location 0x6411248 to Once::call.
  Normal return rejoins at 0x5a6dee6. The vtable's +24 slot resolves to
  0x1774c80. Its initializer call through [rbx] corresponds to the relative
  pointer at 0x64f06c0 to 0x17785f0. The constructor stores AL at +0x48
  after the read_conf call and the shim copies the enclosing +0x40 vector.
* The joined load copies +0x48 to rsp+14 decimal. Three argument pairs at
  rsp+0x50/60/70 bind the root, that byte and stamp to 0x59dbfb0,
  [0x64e2408] and 0x5616320 respectively. The middle slot resolves to
  0x1774e60. Its signed jump table at 0x481bd0 selects 79 distinct strings.
  Each arm tail-jumps via the same Formatter::pad slot as both outer adapters.
  The 42-byte template at 0x433d58 matches the probe's referenced object data.
  The format_inner result moves from rsp+0xc0 to rsp+0x50 and its address
  is passed on the stack to 0x5614960.

## Reconstruction and review candidates

The inferred expression is `{root}/hyperliquid/abci_checkpoints/{name}/{stamp}.lz4`.
Root and Stamp are transparent models of the observed owned and borrowed
string accesses. A plain borrowed Rust build targeted str::fmt. Fat LTO
inlined that call but produced direct PLT32 jumps (19 and 18 bytes).
Neither was counted. Explicit pad adapters preserve the indirect call form.

For coordinator review, two existing abci dependency windows can be upgraded
together. Apply the object's R_X86_64_GOTPCREL as G + A - P, using the unique
relative slot for the registered 0x167fa70 pad body, G = 0x64df720, A = -4,
P = adapter VA plus the object relocation offset. No masks or copied target bytes.

| Existing ID | Offset | Catalogue raw | Placed |
| --- | ---: | ---: | ---: |
| node115-abci-state-diagnostic-string-59dbfb0 | 16 | 17/20 | 20/20 |
| node115-abci-display-str-5616320 | 15 | 16/19 | 19/19 |

The probe uses the live global-constants Display implementation. The independent
oracle interprets the target format tokens and case instructions for all 79 tags
with three synthetic input pairs including empty and UTF-8 strings. Swapping
the first two authentic jump displacements after digest validation preserves
valid instruction targets but must fail the path comparison.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64. Base make doctor and make verify passed.
The release build warns about the existing unused read_aws_name_fallback import.
Replay from repo root with the pinned offline dependencies and Python packages
listed in offline.log. build.sh contains the exact compiler commands.

```sh
p=research/work-items/RE-015-node115-whole-constants-proof
python3 "$p/verify.py" > work/whole115-replay.log
cmp "$p/offline.log" work/whole115-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: offline.log retains both unplaced and placed object bytes,
bindings, FDE sizes, output digest and corrupt-input result. No new window or
gate credit. The probe reconstructs the path expression only. The argument
roles and normal-return interpretation assume the Rust ABI and prior callee
identifications. The unregistered 349-byte root producer and 1,200-byte
consumer still lack full comparisons. format_inner and spawn retain 12 and
126 catalogue raw differences respectively. No runtime, exception-path,
persistence, full caller or whole-ELF equivalence claim.
