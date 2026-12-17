# RE-001 #3929 — startup seeds the periodic payload from the rolling path

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `103151d649acd33863f7d6ce79febea0281bbbcf`. MIT static analysis of
node-runtime, ABCI and l1-shared. Coordinates are linked ELF VAs.

## Evidence

Change types: non-ui

Test results: Python 3.12.3, Capstone 5.0.7 Intel, GNU readelf 2.42.
From repository root on Linux x86-64, run

```sh
p=research/work-items/RE-001-node115-utils-two-word-fastpath/startup-periodic-link
python3 "$p/replay.py" > work/startup-link.log && cmp work/startup-link.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) preserves six complete FDE hashes,
selected raw instructions and data, and six independently rejected mutations
after authentication. No target, file operation under study or child command ran.
The checker uses the pinned image's .rela.dyn and PT_LOAD file offsets.

Proof of change: [prior utility](../README.md) stopped at pair and slot
identities. [Periodic capture](../../RE-017-node115-periodic-capture-layout/README.md)
has payload first at a different caller. [Startup](../../RE-008-startup-initial-box-115/README.md)
identified the height. This replay follows both returned triples through
the previously separate startup caller to the staged move.

* At 0x2b41f3d the zero arm enters 0x2b41f5d. The descriptor at
  0x64479d0 resolves to ten bytes matching both XOR immediates in
  0x2c7d5f0. Equality selects rmp (length 3), yielding
  `{root}/hyperliquid_data/abci_state.rmp` at frame +0x48.
* The shared root slot also feeds 0x38d8100. Its date and height
  template produces `{root}/data/periodic_abci_states/{date}/{height}.rmp`.
  Using the [periodic path](../../RE-008-periodic-state-path-115/README.md)
  interpretation, the first and second triples from 0x38d8240 are
  payload and status. The replay follows each 8-byte lane from callee
  stack +0x58/+0x70 via caller stack +0x70/+0x88 to frame +0x60/+0x78.
  At 0x2b41fbb the pairs are rolling (+50/+58 hex) then payload
  (+68/+70). Nonzero branches away. Zero forwards status (+80/+88)
  into +90/+98.
* On the unequal ordinary metadata arm, 0x38d803d sends rolling and
  temporary to the registered rust-std hard_link FDE 0x5c9cce0.
  Zero leads to preparation of payload via 0x15020f0. Another zero
  sends temporary and payload to 0x1502da0. On metadata success the
  three slices at stack +0x30/+0x40/+0x50 are mv, temporary, payload.
  The builder at 0x15b0450 can reach dispatch 0x1535fd0. This uses
  the [existing move interpretation](../../RE-012-node115-ip-config-file/README.md).
  The two paths are reversed relative to periodic capture.

## Implementation and limitations

`src/l1-shared/src/utils.rs::hard_link_and_replace` uses fs::rename and
explicit cleanup. This startup chain instead includes destination preparation
and command construction. Atomic replacement, shell interpretation, cleanup
and failure equivalence are unproved. Assumes initialized root, ordinary
formatter returns and valid owned triples. No claim of branch frequency,
filesystem outcome, all callers, runtime behavior or error-path closure.
One startup call, six controls, no normalization, new Rust build, byte
registration or gate requested. Next resolve the hard_link compiler
candidate's remaining callback and helper displacements.
