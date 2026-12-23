# RE-006 #3915 · Staged level replacements on node #115

Worker part-orderbook-04. Linux x86-64, base 7f21f18d2f99514a8d8d5c84635931ecb883bada.
Static input artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Only this packet changes. No target execution, registry change or gate claim.

## Evidence

Change types: non-ui

Proof of change: Two improved placement candidates for the coordinator. The
registered [producer rebuild](../RE-006-node115-orderbook-fde-rebuild/README.md)
has 404/471 raw matches per body. The [earlier handoff](../RE-006-node115-level-change-record-handoff/README.md)
follows normal flushing. The [unwind comparison](../RE-001-i11364-w11n21-orderbook-family/README.md)
records LSDA tuples. Here we link the staged value through the growth landing
pad to the exact release switch and independently predict 11 of 17 ELF fields
per producer. All 44 predicted bytes agree per body, including one byte that
already agreed. Both now compare at 447/471, or 894/942 combined. Zero masks.

| Candidate | Complete FDE range | Growth GOT → function | Drop call → function | Table → tag 2 exit |
| --- | --- | --- | --- | --- |
| node115-re006-obfde-25da200 | 0x25da200..0x25da3d7 | 0x64e4f88 → 0x5962310 | 0x25da3c4 → 0x25f9520 | 0x5f0bb8 → 0x25f995f |
| node115-re006-obfde-25da3e0 | 0x25da3e0..0x25da5b7 | 0x64e5a28 → 0x59630a0 | 0x25da5a4 → 0x25f9050 | 0x5f0b98 → 0x25f948f |

Test results: On the base above with this packet added, make doctor and
make verify passed during preflight. Doctor reports exact_rebuild_ready false.
Both crate profiles passed 2 unit and 4 integration tests each. The verifier
rebuilds both producer sections and rejects four corrupt inputs. Commands below.

Runtime logs: [Offline ELF comparison](offline.log) and [Rust tests](rust.log).
The log includes full unlinked and predicted hex, actual RELA offsets, types,
addends and symbols, residual target bytes, helper xrefs and selected disassembly.
The projected crate has no Cargo dependencies. Its lib.rs and adversarial_115.rs
exercise the initialized prefix and payload. They do not implement vector growth
or unwind. The separately compiled producer uses the MIT book, qty and user_state
modules from lib_pie.rs lines 1–108 and ob_stubs from the same packet. Both raw
section hashes match the frozen wave1 previous.json. Stub bodies model ABI and
layout only. The verifier checks emitted code without running the stubs.

## Observed control flow

The equality branch at +0x1b bypasses the quantity store at +0x34. Otherwise
the outer tag 2 is staged at rsp+16. Length differing from capacity skips
growth. The first LSDA tuple covers [0x9e,0xa7), containing the growth call
at +0xa1 and ending before the copy and length publication. On that unwind
edge +0x1bc saves the exception, passes rsp+16 to drop, restores the exception
and calls _Unwind_Resume. The unsigned tag subtraction maps 2 to table index
zero. Both signed entries select only stack restoration and return. Thus this
selected cleanup has no payload release call. No allocator failure, panic,
rollback or external state outcome is asserted. An abort need never use the pad.

## Placement basis and limits

Both predictions are frozen before reading either producer body. The verifier
checks indexed extents against .eh_frame. It uses registered helper identities
from the catalogue, unique GOT relocations and .rela.plt order. Width selects
the grow_one that passes alignment 8 and the corresponding stride to finish_grow.
The bug_log boundary is inferred to be overflow_event using the registered
overflow-event reconstruction. The Debug vtable is selected by its zero-sized
layout and unique dynamic pointer to the formatter referencing TryFromIntError.
For drop, the [iterator evidence](../RE-010-i3919-exchange-iter-records/README.md)
pairs 712/696 outer strides with 648/632 inner strides. The predictor takes
the closest registered exact copy of each corresponding peer and checks its
inner stride and dispatch. Proximity is a hypothesis tested against both
held-out calls. Full helper semantics and original source identity remain open.

ELF types 2, 4 and 9 denote PC32, PLT32 and GOTPCREL. The comparison computes
destination plus addend minus field VA in an offline image of compiler output.
It leaves six PC32 fields per body unplaced. The unwrap string occurs 96 times.
The other five refer to source locations. One emitted symbol is shared by
+0xd6, +0x13c and +0x1a8 despite distinct target locations. No target operands
are used as predictions. Separate exploratory Vec push builds produced helper
sizes 43 or 187 bytes instead of 100, and a small ThinLTO exercise produced
48-byte helpers. No helper rebuild credit is taken. Controls substitute the
next switch entry for entry zero and toggle bit 3 of the grow displacement
on private input copies for each route. They must fail the named checks.

## Replay from repository root

Requires the prepared work/index/node-115-fde.tsv, rustc 1.95.0, Capstone
5.0.7 and pyelftools 0.32. The verifier uses temporary files under work/.

```sh
make doctor
make verify
p=research/work-items/RE-006-node115-part-orderbook-04-proof
mkdir -p work/ob4
CARGO_TARGET_DIR=work/ob4/test cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-level-change-record/Cargo.toml
CARGO_TARGET_DIR=work/ob4/test cargo +1.95.0 test -j2 --release --locked --offline --manifest-path src/node115-level-change-record/Cargo.toml
python3 "$p/verify.py" >work/ob4/replay.log
cmp "$p/offline.log" work/ob4/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
