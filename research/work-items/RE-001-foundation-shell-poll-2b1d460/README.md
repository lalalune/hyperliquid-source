# RE-001 #3906 · Poll of the blocking shell wait task at 0x2b1d460

Foundation allocation, one vendored Tokio dependency window on Linux
x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis, base 9a8b13e0d1. No captured or rebuilt executable ran.

## Evidence

The task table at 0x6449b00 has a RELATIVE relocation to the beginning
of [0x2b1d460, 0x2b1d993). FDE 0x117f54c covers all 1,331 bytes.
[The spawn packet](../RE-001-foundation-shell-spawn-2b3c9d0/README.md)
connects this table to the blocking handoff. This probe tests whether
a borrowed worker with an owned capture also explains the unwinding
and the call at 0x2b1d7a8 to [completion](../RE-001-foundation-shell-complete-2b34500/README.md).

Two independent builds produce the same raw poll and relocation records.
1,095 bytes agree before relocation. All 1,093 bytes outside 58 four-byte
fields and two three-byte TLS instruction rewrites agree. Each GOTTPOFF
operand at +0x8c and +0x521 resolves to -0x1130. The first relaxation
changes a load to an immediate move, the second an add to LEA.
Four TPOFF32 operands use -0x460 and -0x458. The comparison checks the
152 bytes at LSDA 0x262bdc exactly. CIE/FDE checks exclude the CIE
personality address, CIE pointer, initial PC and LSDA pointer and
verify their bindings separately. The four signed table displacements
at 0x604514 select +0x77, +0xbc, +0x34d and +0xca.

The poll loads the capture from task+0x40. Its last 16 bytes spill to
rsp+0x60 before the TLS path. The call at 0x2b1d643 passes rsp+0x40
and the Location at 0x64472d0 through slot 0x64e0a20 to 0x1535fd0.
This agrees with the [shell.rs:129:42 call edge](../RE-001-node115-loc-edge-2b1d637/README.md).
The helper reads a byte at +24 and words at +8 and +16. A string plus
flag is a compatible layout. The worker is opaque. The model Location
is worker.rs:25:13 and the private source location differs. Four
other Locations match Tokio suffix, line and column. All four
diagnostic strings agree byte for byte.

## Ownership model and controls

The probe moves a 32-byte request into a closure and passes it by
reference to a separate track_caller function. The private String uses
ManuallyDrop with one explicit destructor. This models destruction
order without assuming that the source used this type. Removing that
destructor and using an ordinary String gives 1,328 bytes with a
0x68 frame, versus 0x78 in the target. The last load moves past the
TLS path. Taking the string in Drop via mem::take instead gave 1,359
bytes in an exploratory build. The older result probe's 1,246-byte
poll and 199-byte Stage drop are separate negative results.

The verifier rejects truncation, extension, a shifted start, all 1,331
individual low-bit flips and redirections of the switch, worker and
completion operands which would survive a field-only comparison.
It checks every operand against the destination list, GOT bindings
and the _Unwind_Resume import. The same compilation also matches
the following direct callees outside their own relocation fields.

| Target | Method or drop | Bytes | Raw equal |
|---|---|---:|---:|
| 0x2b328a0 | cancel_task | 563 | 472 |
| 0x2aaf700 | Cell | 194 | 156 |
| 0x2aae1b0 | Stage | 208 | 192 |
| 0x2b34500 | complete | 916 | 769 |
| 0x2ab14f0 | poll_future guard | 270 | 227 |

Only the poll receives new credit. Those helper checks cover bodies
and TLS rewrites, leaving recursive operand and unwind validation to
their own comparisons. The runtime waker, worker behavior, source
types, linked data identity, full ELF and foundation identity remain open.

## Reproduction

From the repository root, Linux x86-64, rustc 1.95.0, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and binutils 2.42. The existing
locked builds supply Tokio 1.53.1, jemalloc, anyhow and the combined
shell input. The worker and blocking libraries use one codegen unit
with overflow checks at opt-level 3, then a ThinLTO driver. Inspect
saved objects only. The initial builds reused buildA and buildB from
the completion comparison. Use fresh paths for a clean replay.

```sh
p=research/work-items/RE-001-foundation-shell-poll-2b1d460
s=research/work-items/RE-001-foundation-shell-spawn-2b3c9d0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for root in "$PWD"/work/poll-{A,B}; do
    bash "$s/build.sh" "$root"
    bash "$s/result.sh" "$root"
    bash "$p/build.sh" "$root"
done
bash "$p/build.sh" "$PWD/work/poll-B" --control
python3 "$p/verify.py" work/poll-{A,B}/raw-poll --control work/poll-B/implicit >work/poll.log
cmp "$p/offline.log" work/poll.log
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2b1d460 --stop-address=0x2b1d993 artifacts/node/115/hl-node
```

Use --write on verify.py to regenerate bodies.bin and census.json.
The latter records raw differences, field destinations, LSDA bytes and
helper hashes. offline.log retains the complete two-build comparison.
