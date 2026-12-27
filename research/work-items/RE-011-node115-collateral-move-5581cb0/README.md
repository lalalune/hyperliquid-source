# Node #115 L1 collateral move wrapper at 0x5581cb0

RE-011 packet layout, L1 exchange scope. This is a static reconstruction of one
complete x86-64 function in the collateral transfer path. No catalogue or
milestone changes. The captured ELF is never executed.

| Property | Observation |
|---|---|
| Linux node #115 SHA-256 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Half-open range | `[0x5581cb0, 0x558217a)`, file offset `0x5580cb0`, 1,226 B |
| Unwind | FDE 107113 at `0xf85b48`, CIE `0xca6ed8`, 34 matching CFA operations excluding padding, no LSDA |
| Comparison | 1,174 raw bytes equal, 1,166/1,166 outside relocation fields, 100.00%, `diffs=[]` |
| Direct E8 callers | `0x5586227`, `0x55876ea`, `0x558900f`, `0x558986a` |

## Control flow

The tag at r9 selects the work before transfer. Tag 2 uses the primary key.
A lookup hit triggers mode 3. The predicate on state +0x670 then controls
a second request in mode 0. A null tree root skips dispatch. The two lookup
forms at state +0x6c8 use a high-bit sentinel, tree search at 0x35bf460 and
binary search at 0x4556410. Both paths take a zero result tag as a hit.

On the alternate path, tag 1 supplies a second key and a limit. A hit there
triggers a limited mode 3 request. Its failure jumps to 0x55820fa, drops
the error and returns **without transfer**. Otherwise the primary lookup
can trigger mode 3 before transfer. Primary errors are dropped and execution
continues. The success tag is 0x1a2 and the copied error spans 112 bytes.

The 14 direct operands comprise three calls per lookup form, four to 0x5609df0,
three to 0x5630000 and one to 0x55806e0. The remaining operand uses GOT
0x64e7180, resolved by R_X86_64_RELATIVE to 0x369b360. See
`RE-001-i3923-abci-blp-mode-dispatch-5609df0` and
`RE-007-node115-collateral-move` for evidence about the callees.
The earlier `RE-008-ctr-flag-setter-115` covers a different sibling.

## Replay

From this directory with Rust 1.95.0 in PATH and GNU readelf installed,
set HL_NODE_115_BIN to the digest-pinned ELF for live checks.

```sh
sha256sum -c MANIFEST.sha256
(cd harness && cargo test --offline --locked -j 1)
python3 -B verify.py --offline --check --rebuild --controls
python3 -B verify.py --live --check --rebuild --controls
```

The two local crates forbid unsafe code. Release uses optimization level 3,
overflow checks, one codegen unit, no external crates and no LLVM arguments.
The verifier saves compiler temporaries and skips linking. It compares the
whole STT_FUNC, pins each four-byte operand, and rejects mutations at every
byte plus 12 structural controls. Offline replay combines the unchanged
object with the recorded displacements in a separate buffer and checks the
target body digest. Only live mode checks the full image, dynamic relocation,
callee starts, caller census and target unwind data. Set HL_MOVE_OFFLINE=1
to force offline mode for the Python tests.

The names, enum layout and key meanings are inferred. Opaque helper bodies
model call boundaries. Tests use one-key fixtures. The cold hint, compiler
fence between payload reads and black box on the copied address constrain
code generation. No synchronization behavior is inferred. This evidence
does not establish callee semantics, indirect caller completeness or
whole-node equivalence.
