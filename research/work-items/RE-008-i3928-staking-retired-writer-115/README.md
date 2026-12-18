# RE-008 / #3928 · Owned-buffer retired signer writer

Staking Slice B, bx_wcpz3wf6_agent-3. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8e1986d20db2c2d10359137eafb5aea2287ab351`. Can the other
retired_signers writer be matched, including its field order, literals
and format call? Scope is this packet, fp-staking and generated catalogue
output. No component gate changes.

## Observations

The [snapshot packet](../RE-008-node115-whole-staking-proof/README.md)
left this alternate path open. The borrowed-buffer body at 0x3c392f0
is excluded. In ELF coordinates, the field writer references retired_signers
at 0x3d32c1e and calls the collector at 0x3d32d0d. In the collector at
0x412c6c0, the call at 0x412cbcb reaches 0x3c390c0. The .eh_frame record
at section offset 0x1ac310 spans 0x3c390c0..0x3c392e4.

* Byte +27 of the encoder selects 0x82 (named) or 0x92 (positional).
  The named path emits 0xa9 and validator as immediate bytes.
* At 0x3c39176 the formatter gets a zeroed 42-byte scratch slice, 20
  bytes starting at row +8 and a false flag. GOT 0x64e4d08 resolves to
  0x2eabb50. The returned string goes to 0x41c6610. A write failure
  bypasses the second field.
* The named path then emits 0xb0 and the 16 bytes last_epoch_round
  loaded at 0x3c391c0. The unsigned writer at 0x3d51450 takes the qword
  at row +0. The header and two keys have five separate reserve paths.

## Interpretation and limits

The [MainAgent evidence](../RE-010-node115-main-agent-serialize-identity/README.md)
supports an owned Vec MessagePack serializer and the impl-serde hex call.
The MIT probe adapts the snapshot error and writer ABI models and the
[user state packet](../RE-008-i3928-staking-user-state-115/README.md)
key growth and verification approach. Production helpers are opaque.
Fixture doubles expose the field order, scratch arguments and error paths.
They do not validate the actual formatting or unsigned codec. The raw
pointer writes initialize reserved space before length changes. Marker
writes preserve capacity and pointer. A growth call refreshes both the
length and pointer before the key copy.

The default LLVM memory dependency scan produced 552 bytes and reused
the mode across the header write. Limiting the scan to ten instructions
reproduced the separate mode load. This is a probe setting, with no
claim about original compiler options. Callee identity, collector bodies,
unwind equivalence, full state layout and component denominator remain open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12, pyelftools 0.33, rustc 1.95.0.
Two independent builds agreed. Three pytest checks include two Rust fixtures.
All 548 target byte mutations, nine symbol substitutions, a corrupted
literal, the default scan setting and four source variants were rejected.
Run from the repository root.

```sh
p=research/work-items/RE-008-i3928-staking-retired-writer-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -q -p no:cacheprovider -s "$p/test_retired.py"
objdump -d -Mintel --start-address=0x3c390c0 --stop-address=0x3c392e4 artifacts/node/115/hl-node
```

Proof of change: One previously uncovered FDE, zero raw-equal, one
relocation-qualified, zero unmatched. [records.json](records.json) gives
519/548 raw and 512/512 non-relocation bytes equal. [body.bin](body.bin)
holds the unmodified STT_FUNC. Seven PLT32 calls, one GOTPCREL and one
PC32 reference have four-byte fields and addend -4. The verifier checks
the five distinct bindings in both directions and compares the object
literal with node rodata. No jump table or other data references.

Runtime logs: [offline.log](offline.log) records the comparison, controls
and tests. Only synthetic Rust fixtures ran. Node checks were static.
