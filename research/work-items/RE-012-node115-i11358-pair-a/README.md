# RE-012 · #11358 · Fresh local state to non-validator startup status

Component `node-runtime`, with `hl-node` CLI and ABCI. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Started at `7e3a3e2f96ee21726add273531791fe1555c8eb8`. The shared checkout
advanced to `e66749bc19166b3e5412517ffb857d91c98f686a` during work. MIT.

The [checked source inputs](sources.sha256) reflect the independent replay
at `898dd468d26a28d03d3d8bd0a01dc2da3c948a75`. The first replay there
stopped at the checksum of `src/node115-abci/src/state.rs`. Removing the
single added declaration `pub mod state_trackers;` in a comparison stream
reproduced the original SHA-256
`61fe1db8b7aa34738ad38ff092590bd03f6ed4c36fb118e46192199bd14cba7a`.
With the updated file pinned in full, a clean build reproduced the original
validation log except for the revision line. The startup checks and all
other pinned files were unchanged.

**Which version and rounds leave the local checkpoint path when a freeze
coincides with startup?** The CLI selector can return a fresh checkpoint
whose updated version disagrees with the retained metadata. The existing
[helper test](../RE-001-i11358-w21-startup-metadata-gate/README.md) starts
after selection and supplies a resolver. [startup.rs](startup.rs) joins
the unmodified selector, startup equality check and indexed metadata reader
and projects the successful result into the status fields staged around the
engine call. This is packet-local Rust. No normal CLI, HTTP or container
entry point was changed.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, Python 3.14.10
and Capstone 5.0.7, run

```sh
p=research/work-items/RE-012-node115-i11358-pair-a
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[run.sh](run.sh) pins the source hashes and checks formatting. It builds
only the locked `src/node-runtime` library graph with Cargo offline,
one job, debug info and incremental compilation disabled. Rustc compiles
[integration.rs](integration.rs) as an edition 2024 test with the complete
`src/hl-node/src/cli.rs` module and those rlibs. The default host linker
and test profile apply. This omits hl-node's additional binary features.
No captured code executes. Scratch, Cargo home and build log stay under
`work/i11358-pair-a`. The bind, status, wait, cache and trust boundaries
are injected. The checked public document is `artifacts/node/115/node_metadata.json`,
SHA-256 `9d4e9dd2f8a832ed7cff5eeba815ee5db7665d467cc49957d32b615acbcfa87e`.
All checkpoint fields are synthetic. No sockets, signature operations or captured
executables are used.

## Evidence

Change types: non-ui

Test results: [validation.log](validation.log) records the command, revision,
versions and offline results. The dependency build emitted warnings in
anyhow, chrono and global-constants. Repository checks belong to the coordinator.

Proof of change: With height and freeze both 91, age 840 seconds and input
version 109, the base selector returns `Fresh(110)`. The continuation
rejects that same state against the document's `hv=109`. Input 108 at
the same freeze instead reaches version 109 and returns the projected
height 91 and hardfork round 808. With no freeze, current round 808 and
hardfork round 303 remain separate. Index 115 is never the expected version.

Runtime logs: [Offline run](validation.log), [raw instructions, relocations,
field origins and mutated operands](records.txt). [verify.py](verify.py)
checks the full input digests, decodes actual .eh_frame records with
the repository reader and checks selected instruction boundaries from
each FDE start. It compares the transcription exactly. The three existing
registry rows checked against full FDE hashes are in `fp-abci.json` and
`fp-node-runtime.json`. The seed catalogue was empty.

### Observations

Addresses below are linked ELF VAs in hex. Text file offsets are VA minus
0x1000. The evidence covers selected normal edges in eight FDEs.

1. At 2add95b the materialized pointer is saved at future +90. With the
   scheduled tag set, 2add9fc compares state +10f0 with height +28.
   Equality reaches 2addb77. INC, MOV -1 and CMOVNE saturate the version
   at +18, height goes to +10, round +30 goes to +20 and +10e8 clears.
   The two deadline constants are 540 and 840. See the
   [local status analysis](../RE-012-node115-local-status-round/README.md).
2. On the immediate local arm, 2addf72 takes that pointer and 2addf79
   increments the high-bit tag. The triple at 2add8cc has the pointer at
   +8. Caller 2af4797 receives it at stack +2f8, then 2af47c3 copies the
   first 16 bytes to future +58. At 2af49a0 the tag decodes to 1. Unsigned
   1 minus 2 is above 2, so 2af49c7 branches to 2af4a16 and 2af4a19
   selects 2af4a60. **2af4a67 takes future +60 directly**, bypassing
   catch-up. The pointer travels through R15, stack +10 at 2af523a and
   output +380 at 2af5c28. Chain +b9a is compared at 2af5265 or 2af536c.
3. On [mode 2](../RE-012-node115-nonvalidator-mode2-startup-route/README.md)
   the completed result copy at 2af079c puts that pointer at stack
   +24d8. The caller loads its +18 qword, passes the saved selector byte,
   and calls 64e7468 → 595aff0. The selector and artifact loader share
   poller +151 via +148 lane 9, stack +410, +ae8+30 and +b21. The checker
   passes zero in ECX. The [resolver](../RE-009-abci-startup-version/README.md)
   calls 57c3920 at 50d9f55. The tag-2 payload word +20 returns at +30,
   distinct from index +8. The full qword compare at 595b108 guards
   success. A nonzero return takes 2af3815 before the outer copy.
4. The outer caller reads output +380 into RBP at 2aec184. Before calling
   64e7440 → 5a6bfb0 it stages fields at 2aec356..2aec3b9. After that call
   2aec749 copies four lanes. The first word is held separately in R12
   and tested against 2 at 2aec9f7. Four memcpy calls carry the remaining
   words through stack +3210, +1f50 and +2740 to poller +1a0. A separate
   vector at stack +2f0 is written at 2aecaa6.

| Poller offset | Origin | Interpretation |
| --- | --- | --- |
| +198 | zero | absent consensus round |
| +1a8, +1b0 | state +10, +28 | hardfork height, latest height |
| +1b8, +1c0 | state +18, +20 | hardfork version and round |
| +1d0 | state +30 | separate current round |
| +9a0, +9a8 | state +28, +30 | second height and current round pair |

### Inferences and implementation limits

The first five words shown fit the `GossipStatus` Debug field addresses
and strings at 2c7c740, 60f574 and 459180. The interpretation of zero
as None is consistent with the optional round in the local status analysis.
The positional carry is stronger evidence than the type name. No use of
the unused payload at +1a0, transmission, final consumer or native Rust
layout for the test is asserted. The tag tracker follows selected transfers,
assuming normal returns, preserved registers and no hidden alias writes.
It does not explore every branch, helper effect or unwind path.

## Results and limitations

Five integration tests passed. Controls include earlier and later versions,
high bits, u64 saturation, truncated input, refused trust, missing cache,
wrong chain, missing and stale checkpoints, and retry at 840 seconds plus
one ns. The tracker recovered 8/8 listed fields and rejected 8/8 separately
changed displacements or immediates after decoding, independent of the
digest check. No machine-code comparison, masks, two-build result,
whole-ELF closure or gate credit is claimed. The typed reader projects
fields without native authentication. The harness maps failures to errors
and leaves missing/stale inputs for catch-up. The next question is whether
the first consumer of poller +198 replaces the absent consensus round
before constructing a status reply.
