# RE-010 · #3924 · Cleanup after timing three action routers

Component `action-dispatch`, Linux x86-64 node #115 only. Static comparison of
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `ad09a43daae7968257e53642b9a83bf38569deaf`.
The shared checkout advanced to `7e3a3e2f96ee21726add273531791fe1555c8eb8`
during the work. The selected inputs were unchanged.

The [unwind ledger](../RE-010-node115-action-dispatch-unwind-ledger/ledger.tsv)
has two `cfa-and-table` rows and one `call-site-ranges` row. Can a fresh Rust
build reproduce all three records without discarding padding? The
[105-frame comparison](../RE-010-node115-dispatch-unwind/README.md) tested
different copies. The earlier issue lead at `0x2c76380` already has 820/820
equal bytes outside relocations and an equal ledger row.

## Evidence

All coordinates are ELF VAs with exclusive ends. The metadata VAs here
equal file offsets. For these code VAs subtract 0x1000. The verifier uses
ELF section mappings. [Raw records](records.json) retain the index pairs,
object and target bytes, call-site tuples (relative start, size, landing
pad, action), relocations' destinations for the timing and cleanup calls,
and one incoming direct call per router.

| Router extent | Incoming call | FDE | Exception table | Elapsed call | Cleanup pad |
| --- | --- | --- | --- | --- | --- |
| 0x54a2f90..0x54a39f8 | 0x55f4abb | 0x1353710 | 0x3ab6c0 | 0x54a3982 | 0x54a39df |
| 0x54a3a00..0x54a4468 | 0x55f50b4 | 0x1353764 | 0x3ab6e4 | 0x54a43f2 | 0x54a444f |
| 0x55faa80..0x55fbb49 | 0x551d1e4 | 0x135ef9c | 0x3b65e4 | 0x55fb975 | 0x55fbb2e |

Each target cleanup interval includes the second clock call to 0x5c842e0
and ends immediately after the call to 0x5c84210. Both outer intervals
are [+0x9b2,+0x9f7), with pad +0xa4f. The timed interval is
[+0xeba,+0xefa), with pad +0x10ae. Each pad reaches 0x5620aa0 and then
0x63f0a50. The separate action-1 range covers the call to 0x5620aa0 and selects
the indirect call through 0x64df4c0. The object names these operations
`drop_in_place`, `_Unwind_Resume` and `panic_in_cleanup`.

## Implementation and comparison

The verifier adapts the MIT [aligned Rust probe](../RE-010-node115-dispatch-switches-aligned/)
by combining [outer arm 28 by reference](../RE-010-node115-timed-recording-routers-and-admission/),
the [mode guard](../RE-010-node115-router-mode-guard/) and the
[second timed layout](../RE-010-node115-timed-router-second-instance/)
with 0xb70 extra bytes before mode. Only scratch copies change.

1. **stub** returns `Ok(*end)`. The protected ranges end at +0x9bc and
   +0xec4, immediately after the clock. Exception sections match 107/112
   bytes. The outer FDE is 88 bytes, compared with 84 in #115.
2. **checked** substitutes the existing [duration helper](../RE-010-node115-dispatch-switches/unwind/elapsed.rs).
   The protected lengths change from 10 to 69 and 64. Exception sections
   match 112/112 bytes, including 33 + 33 + 37 parsed bytes and three
   alignment bytes each. Object FDE bytes did not change in this step.
3. **outer** renames the probe function `central` to `outer` and updates its
   call. Rust emits it before `timed` and `direct` instead of last. The
   extra four trailing DW_CFA_nop bytes disappear. The final comparison
   keeps every emitted byte, including padding. Two clean final builds
   produced the same object hash.

Across all variants the three full text bodies match their registered
source hashes. The existing 298 four-byte PC32, PLT32 and GOTPCREL
fields give 8,669/9,625 raw bytes and 8,433/8,433 outside fields. Replaying
the existing destinations gives all 9,625 bytes. Three relocation-qualified
windows, zero raw-equal, zero unmatched. As a binding check, all 276 PC32
switch cells at 0x92671c, 0x92688c and 0x927c78 reproduce the target
and resolve to decoded instruction starts. No new text or switch credit.

**Metadata matches 359/396 bytes before placement and 396/396 after.**
Count one shared CIE (32), three FDEs (252), and three exception sections
(112). The observed layout supplies the addresses. Recompute each FDE's
unsigned CIE back-distance at +4 and apply PC32 with zero addend at +8
(text) and +17 (exception table). CIE 0x103d604 uses PC32 at +19 for the
DW.ref slot 0x64efa28. Its object R_X86_64_64 names rust_eh_personality,
and the target RELATIVE addend is 0x5cad7b0. No metadata masks. The
header pairs and dynamic slots are cross-checks outside the denominator.

## Reproduce

From the repository root on Linux x86-64 with Python 3.14.10, Capstone
5.0.7 and installed rustc 1.95.0 (LLVM 22.1.2). Sequential direct rustc
builds use edition 2021, opt-level 3, overflow checks and one codegen
unit. No Cargo graph, network, linking or execution of the probes or node.
Only temporary builds under `work/i3924-pair-b/` are needed.

```sh
p=research/work-items/RE-010-node115-i3924-pair-b
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

- Change types: non-ui
- Test results: [validation.log](validation.log) records the offline run.
  The verifier rejects all three stub tables, both padded frames, both
  swaps of byte-identical outer LSDA targets and one bit flip per byte
  of the 396 placed bytes.
- Proof of change: [records.json](records.json) retains all three builds,
  including the failed controls. The result supports cleanup of a live
  reply across elapsed-time computation. Rust types and helper semantics
  remain inferences. The naming experiment demonstrates object ordering,
  without identifying the original source name or build flags.
- Runtime logs: [validation.log](validation.log) covers static checks only.
  Repository-wide checks belong to the coordinator.

No ledger, registry or gate change. This probe stops at the callees,
including the [separately compared result drop](../RE-009-node115-abci-executed-rows/README.md)
at 0x5620aa0. Runtime unwinding and whole-ELF equivalence remain open.
Next test whether linking two distinct outer instantiations together
reproduces the observed 84-byte FDE stride and 36-byte table stride
without supplying each record's address.
