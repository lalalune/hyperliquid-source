# RE-012 #3911 · Which worker takes the owned lock capture?

Transport, Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 30be77056b. Static comparison of one complete wrapper at
0x4e47900..0x4e47c9f. No gate change.

## Observations

The [earlier build](../RE-012-node115-whole-transport-proof/README.md)
placed 29 of 34 fields. It left five direct calls zero, with 915/927
equal bytes. The caller at 0x5a34f0d passes mode 1 and a capture address
at rsp+64. The two worker paths use the unique net_utils/src/rw_lock.rs
130:37 location at 0x649ee50. That location and the explicit ownership
transfer in [owned.rs](../RE-012-node115-whole-transport-proof/owned.rs)
support transport attribution even though the callback belongs to ABCI.

[The replay](check.py) resolves the remaining operands independently of
the five target displacements. The question and the choice of referents
come from prior disassembly. The three previously registered helper
bodies in [records.json](records.json) each occur once in the rest of
.text with a matching FDE. Their bytes serve only as search keys.

| PLT32 offset | Selection | Destination |
|---|---|---|
| +0x39 | Tokio with_scheduler | 0x5aa3e60 |
| +0x17d, +0x29c | Worker calling both apply and input cleanup | 0x4f152a0 |
| +0x36f, +0x37c | Outer vector cleanup | 0x4e51960 |

The search checks E8 candidates in all other FDEs for calls to
[apply at 0x4fcac10](../RE-008-slow-abci-apply-block-115/README.md).
It also retains workers of the previously observed length with two
possible calls to the input cleanup at 0x5b0c670. Complete instruction
decoding leaves two 2,613-byte candidates. Both call that cleanup twice.
Only 0x4f152a0 has both apply edges, at 0x4f1532c and 0x4f15ae2.
The other worker at 0x4f122c0 fails this test. The selected worker calls
cleanup at 0x4f15c4d and 0x4f15c9d. The capture drop reaches the same
cleanup at 0x4e5198d and 0x4e519ed.

## Comparison

Two independent ThinLTO builds produce identical full STT_FUNC bytes,
relocation lists and unwind records. Only trailing .llvm.<digits> on
compiler symbol names is removed. The raw objects agree with #115 at
801/927 bytes and 788/788 outside 34 four-byte fields and the three
opcode bytes of the GOTTPOFF initial-exec to local-exec relaxation.
The prior placement code uses the separate 0x4e45a30 reference and
the Location query. The additional five fields use S + A - P with
addend -4. [The placed body](rebuilt.bin) agrees at 927/927 with no
remaining masks. The FDE at 0x1303cc8 agrees outside the CIE, start
and LSDA pointers, including all CFI and padding. The 92 LSDA bytes at
0x37d9dc match exactly. The replay changes each role address by one
and flips one bit at every target byte, including the endpoints.

The worker, scheduler and destructor in the probe model call boundaries.
Their types, inner fields, unwind sentinel and return convention are
inferred. Only the wrapper receives credit. The earlier registrations
of the scheduler and both cleanup bodies remain separate. Data and
vtable contents, source-level payload identity, worker and apply body
equivalence, indirect callees and complete component coverage remain
open. Next compare the two worker FDEs around their differing callees.

## Reproduce

Run at the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. The unchanged prior
build uses locked offline Tokio 1.53.1, edition 2024, optimization 3,
four codegen units, overflow checks and ThinLTO. It compiles the driver
without running it. The two build logs stay under work/. The saved
[offline log](offline.log) covers the comparison and controls.

```sh
d=research/work-items/RE-012-i3911-owned-lock
bash "$d/build.sh" >work/owned-lock.log
diff -u "$d/offline.log" work/owned-lock.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

To reproduce registration, add `--register` to the build command and run
`make catalogue`. The existing channel-forwarder registration function
checks all shards for overlaps and writes only the transport shard and
evidence hashes in the index.
