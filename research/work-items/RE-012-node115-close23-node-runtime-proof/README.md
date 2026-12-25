# RE-012 #3927 · Replica response serialization on node #115

Linux x86-64 node-runtime, original ELF VAs. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `f9da05f51bbdb6ffc24375b003743eac78660f8a`.
Can Rust reproduce both non-nil branches of the replica response writer,
including the call and data placements?

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, rustc 1.95.0. Clean offline builds passed the wire test, full FDE comparison and four rejection controls. `make doctor` passed. Base `make verify` stopped at verify_packets with a digest mismatch for `src/node115-agent-erase-state/nonce.rs`. No full-suite claim.
- Proof of change: [Independent Rust](response.rs) and locked vendored dependencies in Cargo.toml and Cargo.lock reproduce the previously uncompared 354-byte caller at `0x4d6d450..0x4d6d5b2`. [Verifier](verify.py) predicts all nine relocation fields from other code and data.
- Runtime logs: [Offline output](offline.log) includes both unmodified hex bodies, all 30 raw difference offsets, ELF fields, helper hashes and controls. Only the reconstructed test runs. No captured execution.

From repository root with work/ present, replay and check MANIFEST.sha256.

```sh
make doctor
make verify
d=research/work-items/RE-012-node115-close23-node-runtime-proof
python3 -B "$d/verify.py" > work/close23-replay
diff -u "$d/offline.log" work/close23-replay
python3 -B "$d/verify.py" --scope > work/close23-scope
tail -5 work/close23-scope
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier runs Cargo +1.95.0 test and rustc with --locked --offline
--release -j2 in a fresh target directory under work/. The object build
adds `--emit=obj -Cllvm-args=-inline-threshold=25`. Capstone x86-64 detail
mode and pyelftools versions are in the log. The optional scope output
depends on the current catalogue.

## Observations

The [subscriber analysis](../RE-012-node115-gossip-replica-subscribers/README.md)
and [outer map](../RE-012-node115-artifact-and-stream-msg/README.md)
locate the boundary. In the FDE at 0x4d6d890, the named key is resps.
At 0x4d6dafd the value is at +0x58. Tag 2 takes the nil call, otherwise
0x4d6db2c calls the candidate. The comparison at 0x4d6db31 branches to
the result copy on mismatch before the height path. The candidate's
`80 3e 01` selects Hash on equality. Its string input starts at +1 and
the hex call uses 32 input bytes and 66 output bytes. The other path
loads +0x10 and +0x18 for Full. All 90 instructions are reachable by
following local branches and call fallthrough within the actual FDE.

Disjoint placement inputs checked by the verifier are

* 0x4d6d8c3 and 0x4d6daee for map length and string. Both targets have
  raw-equal foundation comparisons, 735 and 1201 bytes respectively.
* 0x4d6d1c6 and 0x4d6d299 in the adjacent serializer for Hash and Full.
  The compiler's own literal symbols select the corresponding four bytes.
* 0x4e0e025 in the proposer writer for the GOT slot. Its RELATIVE
  addend selects impl-serde to_hex_raw, previously 338/398 raw equal.
* 0x4e36b48 in the [vector consumer](../RE-010-node115-l1-shared-hash-byte-matches/README.md)
  for the sequence writer. The peer loads pointer and length from +8
  and +16. Its callee selects a 56-byte step and calls write_array_len.

The raw object has 324/354 equal bytes. Only the nine 4-byte RELA
ranges listed in the log are excluded from the 318/318 fixed comparison.
For each field the verifier independently compares destination plus
addend minus field VA with the target displacement, using the slot VA
for GOTPCREL. All 36 bytes agree. Neither image is patched. Flipping a
bit in the tag comparison, Hash reference, GOT displacement or sequence
call separately fails the corresponding comparison after authentication.

## Inferences and limits

The derived enum and slice adapter explain the two paths. The live
`src/node-runtime/src/connections/replay.rs` producer supplies Hash or
absence. No production Full producer is inferred. The wire test checks
leading-zero hex and an empty Full array. The seven-word element stands
in for stride only. Nonempty elements and the 616-byte sequence helper
remain unresolved. The initial direct Vec build inlined writes (1677
bytes). The comparison uses a fallible dyn Write sink, exported writer
function pointers to retain general rmp calls, and an out-of-line sequence
adapter. These preserve caller boundaries without establishing the original
writer type, helper implementations, compiler flags or linked layout.
Only the response function in the relocatable object is proposed for
registration. Its placement comparison is conditional on the peer bindings.

At base the mapped inventory has 624 exact aligned spans across components
among 858 FDEs, including 30 of the 99 Location closure rows. There is
zero overlap with this candidate. The inventory mixes anchors, brackets
and historical registrations. It cannot establish complete ownership.
The current runtime catalogue separately has 694 aligned windows, 194 raw
equal, 25,217 unequal bytes, and listener mismatches at 0x2a64130 and
0x2b905a0. Unattributed outbound code, data, unwind and integration remain
open. Identity stays false. Next compare the sequence helper and its
element dispatch against both callers. No registry, src or gate changes.
