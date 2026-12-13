# RE-012 · When is the restored gossip state accepted?

Linux x86-64 node #115, component `node-runtime`, ELF virtual addresses in
hexadecimal. Reference `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Evidence

Change types: non-ui

Proof of change: The [startup receiver](../../../src/node-runtime/src/connections/startup.rs)
can now start state decoding while receiving EVM pages, verify the restored
height, chain and ABCI root, and remove a published checkpoint on failure.
The [application test](../../../src/hl-node/tests/gossip_checkpoint.rs)
reopens the actual synthetic EVM checkpoint in the build callback. It checks
that rejection removes only the requested height. The [runtime errors](../../../src/node-runtime/src/error.rs)
retain the two digest operands in the order used by the binary.

Test results: Two independent builds passed the [four integration tests](checkpoint.sh)
and reproduced all 312 worker cases, 512 formatting cases and the prior
880 admission cases each. The 97 runtime and 22 selected application tests
passed on retry. Initial attempts encountered a missing rustdoc executable
under the isolated Cargo home and a missing order_batch module in unrelated
concurrent changes. The catalogue tests saw moving registry counts. The
[log](validation.txt) keeps those failures and retests. Inventory reproduction
and the generated catalogue check passed. No full-suite or identity claim.

Runtime logs: [Offline checks](validation.txt), [instruction records](records.json)
and [raw event and formatting output](cases.txt). Only rebuilt code ran on
loopback and synthetic fixtures. No node execution, keys or public networking.

## Worker and join

* The [state admission path](../RE-012-node115-gossip-state-admission/)
  provides a vector at +448, height +460, hash record +468 and the last
  digest +508. The vector at stack +220 becomes the seventh argument at
  2ad8f28. The spawn shim receives it at stack +260 and places its three
  words at +28 in the 64-byte closure. Its vtable 64512a0 selects 2dd68b0.
  The thread creation call goes through 64e1580 to 5c87b50 and pthread_create.
* The worker's slot 64e86b0 resolves to 4d99190. That helper supplies both
  vector pointer and length to 4bacee0. Decoder result 9 yields 44 and the
  decoded pointer. Other ordinary results yield 38 after error disposal.
  Both return all three original vector words. The dispatcher stores the
  tag at packet +10, decoded pointer at +18 and vector at +58. Its unwind
  arm at 2dd6aa9 selects the high-bit sentinel instead of a capacity.
* The caller keeps the 24-byte handle at +578. Failure of the [page
  receiver](../RE-012-node115-gossip-evm-checkpoint/) reaches pthread_detach
  at 2ada121. That receiver already handled directory cleanup. Success at
  2ad9e70 recomputes the checkpoint path, reloads the original height and
  copies the last digest to stack +90. Arguments to 56467d0 include this
  digest, the chain byte from +57 via +959, and all 128 bytes of the hash
  record. The hash record is distinct from the 32 bytes used for comparison.

| Decision on the selected ordinary path | Evidence | Result |
| --- | --- | --- |
| Worker unwound | 56468f8 tests the returned vector sentinel | 42 ThreadJoin |
| Decoder failed | 56469ef propagates the worker tag | 38 AbciStateDeserialize |
| Height differs | 56469fe compares decoded +28 and advertised height | 3a L1HashHeightMismatch |
| Chain differs | 5646ba8 compares built +b9a and the saved chain byte | 43 Chain |
| ABCI root differs | 5646c7d through 5646cad compare all 32 bytes | 3c AbciDigestMismatch |
| All checks passed | 5646ef0 stores the builder pointer at +8, followed by the auxiliary pointer at +30 | 44 success |

OS join failure and a failed spawn reach separate panic paths. The worker
panic case here uses an unwind-enabled build. The release profile with
panic abort cannot return this synthetic worker panic as a join error.
The height comparison precedes the direct state builder. That builder
materializes a 0x42c8-byte state. On matching chain, 5646bdb calls 4e46090
with mode 1 and the returned state. The next call at 5646bf0 reaches
[the ABCI root entry](../RE-009-node115-abci-blake3-root/) via 64e7820.
This resolves both inputs to the [previously identified comparison](../RE-012-node115-joined-state-provenance/).
On success the separate 176-byte auxiliary record includes the original
serialized state descriptor, evidence and height. On either post-build
rejection the built value is dropped before the caller probes the directory.

A non-44 result at 2ad9fd5 reaches the directory check at 2ada3d2 on the
normal diagnostic path. The caller removes an existing directory through
1561530, disposes any removal error and reloads the original tag at 2ada414.
An already-written EVM marker does not block removal. A failed removal can
leave that marker in place. A page error returns without waiting for decode.

## Error payloads

The [message template study](../transport-fmt-template-115/) stopped at
the two hash printers. The ordinary Display table at 92882c selects 564b0bb
and 564ae01 for tags 3b and 3c. Both address +1 then +21. Their printers
57d1030 and 53d55c0 wrap the value with the L1Hash and AbciDigest names.
Both reach 5bb77e0 with the alternate flag from 9400d5. It emits 0x and
iterates over 32 bytes in memory order. The template at 459170 requests
two digits with zero padding. The loop at 5bb9300 uses the lowercase
digit table 455d40. The height template at 43d210 labels state before
quorum. The [earlier display witness](../RE-005-node115-transport-runtime-logic-wave2-byte-matches/)
used substitute hash printers. Its relocation-level match alone cannot
establish the output of those printers or the literal contents.

## Validation boundaries

The verifier checks the FDE extents and instruction bytes, relative targets,
imports, branch polarity, source fields and compact format templates.
[The probe](probe.rs) uses channels to hold decoding until marker publication
or the return from a failed receipt. No timing assumption establishes order.
It independently constructs the MessagePack bytes for a root leaf and an
indexed child, then uses the locked blake3 reference. Nine branch inversions
change the observed decisions. Each worker row has a mode, storage flag,
height, gate sequence, events, next frame and outcome. Modes 0–4 are
success, decode error, worker panic, wrong height and wrong chain. Modes
5–36 flip one digest byte each. Modes 37 and 38 fail a page and the open.
Flags 0–3 select ordinary cleanup, an absent directory, a failed removal
and a failed marker. Events D, O, K, F, M, B, C, X and R denote directory
probe, open, compaction, file probe, marker write, build, capture, state
drop and removal. The final 512 rows cover both formatters for every byte.

The decoder, application state builder, capture and actual quorum policy
are caller boundaries. The integration fixture decodes a small synthetic
array. The target's full schema, native storage, native panic machinery,
diagnostic side effects, cancellation and whole-node behavior remain open.
The runtime keeps existing optional decode detail for other consumers. The
worker discards it. These are semantic results with no byte-window credit.

## Reproduce

From the root with the cached reference crate, Python, Capstone and pyelftools
on PYTHONPATH for the older join verifier. The earlier admission probe is
recompiled with a pattern accepting the recovered error fields. Its expected
trace file and historical sources are unchanged.

```bash
set -e
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-joined-digest
export TMPDIR=/dev/shm CARGO_BUILD_JOBS=2
CARGO_TARGET_DIR="$PWD/$d/state-vectors" cargo +1.95.0 build --locked --offline --release \
    --manifest-path research/work-items/RE-009-node115-abci-checkpoint-execution/vectors/Cargo.toml
for n in 11 12; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
    CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
bash "$p/checkpoint.sh" "$d"
python3 -B "$p/joined.py" "$d"
python3 -B research/work-items/RE-012-node115-joined-state-provenance/verify.py --target artifacts/node/115/hl-node
python3 -B research/work-items/RE-009-node115-abci-blake3-root/verify.py --self-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)" CARGO_HOME="$PWD/$d/offline-home" \
    CARGO_TARGET_DIR="$PWD/$d/build11" cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
CARGO_TARGET_DIR="$PWD/$d/target" cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml \
    --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime --test gossip_checkpoint
```
