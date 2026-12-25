# RE-010 #3924 direct display-name caller on Linux x86-64 #115

Worker nested-action-dispatch-051, action-dispatch. Tested base
`9db3ecb8aeb997a60d0e196669550811521923cf`. Static target
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet adds a verifier, raw replay log and manifest for the existing
`node115-fp-action-dispatch-name-2c08600` row. Coordinator candidate for
two additional placements in that row only. No registry, code or gate edits.

## Boundary and observations

`src/node115-display-name-decision/direct/Cargo.toml` builds a no_std library.
Its classify_direct computes rejection from logical keys and calls the parent
classify. The earlier RE-010-node115-part-action-dispatch-01-proof covers
resolution and membership. This check follows the key beyond that predicate.
RE-010-node115-text-handlers used a black_box display stand-in. Its compiler
symbols identify call roles, without implementing the writer. The nested
request probe's “direct” copy at 0x2392200 is a different caller from the
central route at 0x2c08600. No Rust was newly compiled for byte comparison.

The log gives linked VAs, actual .eh_frame records, complete body hashes and
selected instruction bytes. In the central caller, after 0x2a8ab70 and the
prior checks, 0x2c202b0 receives rsp+32. The next gate 0x2c206b0 receives
a 16+4 byte copy from that slot at rsp. After both gates the caller reloads
20 bytes via r12 (entry rdx) into rsp+256 and passes that address in rdx to
the writer. Removing each of 16 selected instructions individually disconnects
the writer from entry on the normal CFG, including the two gate calls, key
loads and the length comparison. The verifier checks r12 preservation through
the loads and direct stack writes after the copy. This distinguishes the
working key used for admission from the original pointer used for the writer.
It assumes ABI preservation and ordinary nonaliasing. It cannot establish
whether a helper mutates pointee contents. The CFG treats bounds and allocation
failure calls as terminal and excludes exceptional edges (259/266 instructions
reachable). FDE ranges alone do not establish all code boundaries.

## Independent placement check

RE-010-i3924-action-dispatch-relocations-wave1/placed.bin supplies the
registered 1,224-byte input at offset 16815. Seven differences remain, all
inside two four-byte zero fields. Historical destinations were known during
investigation. The replay ignores their annotations and derives both values
before decoding the tested caller, using signed S + A - P with A = -4.

* PLT32 +1038 corresponds to main::display. The sole display_inner relocation
  in RE-010-node115-request-wrappers-2's 0x2392200 record identifies the
  disjoint call at 0x239228d. Its destination matches the registered display
  core FDE and hash at 0x2c76380. Shared writer identity is the hypothesis
  tested by the direct call comparison.
* PC32 +1161 has the same anonymous compiler symbol as two sibling
  text-handlers relocations. Both peer LEAs independently identify
  0x6493b30. R_X86_64_RELATIVE and the 24-byte record resolve the filename
  suffix indexmap/src/map.rs at 762:26. In the direct caller the unsigned
  index check at 0x2c086e9 branches to this LEA. The following call receives
  index, bound and record address. A bounds diagnostic is inferred.

All 1,216 other bytes and all eight predictions agree without a mask.
The registered count remains 1,217/1,224 pending review (+7 candidate).
No machine code is patched. Existing placements are inherited. This does
not close callee bodies, unwind behavior, runtime semantics or whole-module
identity. No new membership or implementation equivalence is claimed.

## Replay and validation

From repository root with Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32,
using local authenticated inputs and the checked-in catalogue, run

```sh
p=research/work-items/RE-010-node115-nested-action-dispatch-051-proof
mkdir -p work/051
make doctor >work/051/doctor 2>&1
make verify >work/051/verify 2>&1
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/051/build" cargo +1.95.0 test --offline --locked --manifest-path src/node115-display-name-decision/direct/Cargo.toml
python3 -B "$p/verify.py" >work/051/replay
cmp "$p/offline.log" work/051/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Before edits make verify exited 2 after signature and import
checks with `verify_packets: Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`.
The isolated child tests passed (2/2). Replay rejects a corrupt filename
length in the real Location record, a truncated caller and two incorrect
symbol choices. The target is never executed.

## Catalogue replay

The generated catalogue now reports raw equality counts without individual
difference offsets. The verifier pins the original offsets and source hashes
from the comparisons at the tested base above. The offsets were independently
recomputed from the registered sources and the #115 ELF at
`807ef31987294b680d43fd5479daa599a665f3a6`.
The source is the same 1,224-byte slice of `placed.bin` described above.
The catalogue must still identify the caller, its full target hash and
1,217 raw-equal bytes. Both predictions and all four rejection checks remain
independent of the raw count.

The replay used Linux x86-64 under emulation with Python 3.12.16,
Capstone 5.0.7, pyelftools 0.32 and Rust 1.95.0, offline.
The commands above reproduced `offline.log` byte for byte, including
the negative controls. The original repository-wide check results above
are retained. This replay covers only the packet and its stated inputs.
