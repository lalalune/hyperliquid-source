# RE-012 · #3911 · Transport cleanup in 13 blocking wrappers

Do the existing Rust lock and typed TCP decoder models reproduce the
unwind programs and cleanup routes of Linux x86-64 node #115?
The target is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `ba795cb0008e1b81050d2b19c43dc3b44dfcd76b`.
The shared checkout advanced to `c46f43fc0e5afb0a7209083e0039c82aabd73194`
with no diff in [the 26 pinned inputs](inputs.sha256).

Local main reports 236 transport windows and 121,463 bytes, 3/4 gates.
The seed list is empty. These 13 first-party entries in the
[transport shard](../../byte-windows/fp-transport.json) had no unwind
verdict. The [bulk ledger](../RE-002-node115-unwind-comparison/open.tsv)
lists five as `not-built` and eight as `build-failed`. None occurs in
its results. This packet compares all 13 without editing either ledger.

## Evidence

Change types: non-ui

Test results: [Offline validation](validation.log) includes tool versions,
two sequential builds, identical saved blocking objects across runs, normal
and optimized Python replays, and 170 rejected controls per pass.

Proof of change: [Raw records](records.json) bind ten compiled functions
to 13 target FDEs. Four 748-byte lock instances use the same specialization.
All 13 exception sections match directly, including the final three zeros
each. The 1,056 bytes comprise 1,017 bytes of language-specific data
(LSDA) and 39 alignment bytes. No masks. All 13 frame records match
after placing pointers. The shared 32-byte CIE is counted separately.

Runtime logs: [Static build and comparison output](validation.log).
Neither the capture nor the linked drivers ran. The coordinator handles the
central make checks and submission. No network or live PR query.

### Observations

Addresses are original ELF VAs. Offsets in `.eh_frame_hdr`, `.eh_frame` and
`.gcc_except_table` equal VAs in this ELF. Subtract 0x1000 for file offsets
in `.text` and `.plt`. Each row below is also bound to an incoming E8 call
decoded from its caller's FDE start.

| Caller instruction | Wrapper | FDE | LSDA | Payload bytes |
|---|---|---|---|---:|
| 0x56490a7 | 0x4e44fd0 | 0x130383c | 0x37d538 | 69 |
| 0x5649e37 | 0x4e462b0 | 0x1303a94 | 0x37d778 | 69 |
| 0x5647767 | 0x4e46b50 | 0x1303b3c | 0x37d82c | 69 |
| 0x5648447 | 0x4e47060 | 0x1303bd8 | 0x37d904 | 69 |
| 0x5648a77 | 0x4e47ca0 | 0x1303d14 | 0x37da38 | 69 |
| 0x5647df1 | 0x4e45700 | 0x1303920 | 0x37d610 | 69 |
| 0x5860adc | 0x4e47570 | 0x1303c74 | 0x37d994 | 69 |
| 0x5860d25 | 0x4e483d0 | 0x1303df8 | 0x37db58 | 73 |
| 0x5860882 | 0x4e49110 | 0x1303f38 | 0x37dca0 | 69 |
| 0x5860742 | 0x4e465a0 | 0x1303ae8 | 0x37d7c0 | 105 |
| 0x5860e5c | 0x4e48760 | 0x1303e4c | 0x37dba4 | 105 |
| 0x5860bfc | 0x4e49490 | 0x1303f8c | 0x37dce8 | 105 |
| 0x58609bc | 0x4e4a1e0 | 0x1304100 | 0x37de74 | 77 |

The verifier decodes 151 ULEB128 site rows. Each tuple is a relative start,
length, landing offset and action. Zero landing means no local pad. Of
97 rows with pads, 35 use action 1 (filter −1). These pads call through
0x64df4c0, RELATIVE to 0x1680cab, corresponding to `panic_in_cleanup`.
The 234 call records give instruction hex, direct destination or GOT slot,
and zero-based row containing return PC minus one. Null denotes a gap.
Each wrapper calls PLT 0x63f0a50 through which JUMP_SLOT 0x64ee178
imports `_Unwind_Resume`.

Eleven calls through 0x64df848 correspond to checked subtraction in
[the inlined model](../RE-012-i3911-net-utils-maybe-block-in-place-wave3/lib.rs).
At 0x4e46a9b the protected call lands at 0x4e46b13, which calls 0x57e2590
at 0x4e46b1e. All three overflow paths in this wrapper first call that
helper. The corresponding triples for 0x4e48760 and 0x4e49490 call
0x57e5130 and 0x57e44e0. Each such call has a further action-1 pad.
In the Copy model at 0x4e4a1e0 the call at 0x4e4a6e5 has no pad.
The call at 0x4e4a6fe lands at 0x4e4a706 and reaches the runtime reset
slot 0x64e61d8 directly. This distinction supports payload destruction
before resuming unwinding in the three Drop models.

All eleven LEAs name Location 0x64b0f20, whose RELATIVE pointer reaches
0x444056, `z_forks/bincode-fork/src/lib.rs`, line 171 column 22. The
compiled PC32 and R_X86_64_64 chain instead names the wave3 probe's
`lib.rs`, line 118 column 22. This data mismatch remains open.

## Implementation and comparison

[build.sh](build.sh) reuses the MIT [lock](../RE-012-i3911-rwlock-maybe-block-in-place/),
[wave2](../RE-012-i3911-net-utils-maybe-block-in-place-wave2/) and
[wave3](../RE-012-i3911-net-utils-maybe-block-in-place-wave3/) probes.
The wave2 locked Tokio 1.53.1 dependency build is shared across both
passes. Each pass compiles six configurations with rustc 1.95.0, edition
2024, O3, checked overflow, four codegen units, a PIE bitcode rlib and
ThinLTO driver. The dependency profile uses 64 units. Absolute source
paths may change whole-object hashes across machines.

[verify.py](verify.py) requires complete STT_FUNC and FDE extents and
the archived unlinked bodies. Of 12,628 code bytes 10,763 agree raw.
All 13 bodies agree outside 470 four-byte relocations (185 PC32,
94 PLT32, 140 GOTPCREL, 51 GOTTPOFF, addend −4). The last kind also
allows the checked three-byte TLS instruction rewrite. Each field offset
and kind is in `fields`. No new code credit.

The header leads to each FDE. The object PC32 references must point to
the selected function, its exception section and the personality slot.
949/1,092 FDE bytes agree raw, zero entire records. Placement computes
FDE+4 minus CIE VA at +4 and the signed distance from each field to the
function at +8 and LSDA at +17. The CIE at 0x103d604 uses +19 for the
indirect personality slot 0x64efa28. Its RELATIVE addend 0x5cad7b0
binds to the registered 1,439-byte Rust personality. The object uses
DW.ref and R_X86_64_64. No padding trimmed. Placement assumes observed
target addresses and does not predict linker layout.

Each record rejects single-bit changes to CIE instructions, range, CFI,
three PC32 placeholders and their addends, site length, landing offset,
action and alignment. Redirecting 0x37d538 to its byte-identical twin at
0x37d82c also fails FDE placement. During development changing the code
addend produced a missing FDE lookup. The verifier now rejects that
case explicitly before indexing the object record.

## Reproduce

From the repository root on Linux x86-64 with the locked crates cached,
Python 3.14.10 and Capstone 5.0.7. The logged run used an isolated copy
of the cache and taskset CPU 3. Choose any available CPU for replay.

```bash
set -eu
P=research/work-items/RE-012-node115-i3911-pair-b
W=work/i3911-pair-b
sha256sum artifacts/node/115/hl-node
sha256sum -c "$P/inputs.sha256"
(cd "$P" && sha256sum -c MANIFEST.sha256)
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
taskset -c "$cpu" bash "$P/build.sh"
for f in "$W"/a/*/driver.blocking.*.o; do cmp "$f" "$W/b/${f#"$W/a/"}"; done
python3 -B "$P/verify.py"
cmp "$W/records.json" "$P/records.json"
python3 -B -O "$P/verify.py"
cmp "$W/records.json" "$P/records.json"
```

## Results and limitations

Static evidence only for the selected records. Model types, exact payloads,
callee identity, panic behavior and transitive cleanup remain unproven.
No gate requested. Next compare the three payload helpers beginning with
0x57e2590 against the caller's result destructor at 0x57d7990.
