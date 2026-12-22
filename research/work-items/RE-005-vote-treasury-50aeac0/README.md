# RE-005 #3912 · Validator vote treasury fields at 0x50aeac0 and 0x50b2bb0

Action-wire, Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 21e3416e6a. The RE-010 registry describes the generic at
0x50aeac0 as having no established caller. Which fields use this body,
and how does it differ from the adjacent address writes?

## Evidence

The Action calls at 0x4d835ee and 0x4d8aeee reach the indented and
compact ValidatorL1VoteAction serializers identified in
[RE-010](../RE-010-i3912-validator-l1-vote-json-bytes/).
[The log](offline.log) retains both sets of key loads, lengths and
call bytes, plus full unplaced object and target bytes for the helpers.

| Key | Literal | Call in 0x50cee10 | Call in 0x50d20a0 | Callee |
|---|---|---|---|---|
| treasuryStaker | 0x91b63e | 0x50cfc2e | 0x50d2e2e | 0x50aeac0 |
| treasuryEvmAddress | 0x91b64c | 0x50cfc57 | 0x50d2e57 | 0x50b2bb0 |
| evmRebalanceContract | 0x91b65e | 0x50cfc83 | 0x50d2e83 | 0x50b2bb0 |

The two complete FDEs [0x50aeac0, 0x50aec5a) and [0x50b2bb0, 0x50b2ca2)
load Address at 0x935ee7 and call 0x4fe57a0. The longer one adds a
64-byte allocation via 0x64df480 and loads User at 0x45a0ec. Both
use the same vector growth slot 0x64e5f98. This is consistent with
buffering User(Address) for treasuryStaker and Address for each of the
last two fields. It establishes a caller for the shared code. The
original generic type and other users of identical code remain open.

## Implementation and comparison

The locked RE-010 harness and [pretty tuple build](../RE-005-pretty-tagged-tuple-5117a00/)
provide the Action, borrowed vector and formatter. [fields.patch](fields.patch)
outlines serde's buffered field append for long keys except length 15
to separate the final three E fields from technicalStaker. Both paths
use the same Content conversion and vector insertion. Distinct string
and token wrappers, function pointer retention, a separate caller and
a cold inlining threshold of 121 are probe choices. No original build
flag or length-based dispatch in #115 is inferred.

Two clean rustc 1.95.0 builds agree. The Rust caller has the same
key and callee sequence at relocation offsets 3711, 3749 and 3790.
Without retaining the User field function pointer, the 14-byte key
moves into the helper, which grows from 410 to 418 bytes. Both
address calls still select one 242-byte function.

| Bytes | Raw equal | Equal outside fields | Fields | Equal CFI rows | Raw-equal LSDA |
|---:|---:|---:|---:|---:|---:|
| 410 | 368 | 366/366 | 11 | 10 | 48 B |
| 242 | 219 | 218/218 | 6 | 10 | 32 B |

Only compiler PC32, PLT32 and GOTPCREL fields of width four and addend
-4 are masked. Replay checks each destination, both literals including
the cross-unit Address symbol, each dynamic slot and the unwind import.
One bit flipped at each byte and length changes of one byte fail.
0x4fe57a0 matches outside its fields. The local Content drop is 893
versus 1005 bytes. The independent drop and grow_one witnesses are
checked separately. Allocator identity remains open.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, binutils
2.42, Capstone 5.0.7 and pyelftools 0.33, using fresh output folders,
run the following static checks. No linked executable is run.

```sh
p=research/work-items/RE-005-vote-treasury-50aeac0
for x in a b control; do bash "$p/build.sh" "work/vote144$x" "$x"; done
python3 -B "$p/replay.py" work/vote144a work/vote144b work/vote144control >work/treasury.log
diff -u "$p/offline.log" work/treasury.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both helpers are already registered. Zero new windows and no gate
change. The pretty parent is 5987 versus 5483 bytes. The compact
parent (5115 bytes) supplies target xrefs only. Next isolate the two
Vec::push_mut inlining decisions without changing the cleanup paths.
