# RE-012 #3911 · Inlined EvmKvsMsg frame reader and four deadline drops

Component `transport`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [previous RPC probe](../RE-012-node115-rpc-frame-read-poll-partial/README.md)
listed an extra compression observer outside the four standalone TCP polls.
This work follows that call to an inlined reader, separates the helper
partitions of the two large polls, and predicts 24 previously unverified
relocation destinations in four registered dependency copies. No registry or
gate change. Source baseline `979e2fa219541d989738686f494d3d5c00d0d557`.
The selected packet inputs and LSDA parser remained unchanged through
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.

## Evidence

All original addresses below are ELF VAs. File offsets are VA minus 0x1000
for .text and VA for .rodata. [verify.py](verify.py) uses the FDE index
only for lookup, re-decodes the actual CIE, FDE and LSDA, and requires a
complete linear decode. It scans .text for E8 and E9 rel32 operands
targeting the five selected entries. All 21 hits land on direct calls within
the decoded caller FDEs and have bounded LSDA rows. This excludes indirect
calls and makes no general claim about instruction reachability.
[observed.json](observed.json) gives sites, pads, six tables, selected
instruction bytes, hashes and the 24 boundary cases.

| Destination | Direct sites | Distinct callers | Observed partition |
| --- | ---: | ---: | --- |
| RPC 0x5ab4390 | 7 | 6 | Three internal calls to 0x5ab3a50 |
| Listener 0x2b788e0 | 6 | 6 | Two calls to 0x2b780d0 and one to 0x2b698f0 |
| Exact read 0x5ab3a50 | 3 | 1 | RPC only |
| Header 0x2b780d0 | 3 | 2 | Listener and 0x2cad9b0 |
| Timed body 0x2b698f0 | 2 | 2 | Listener and 0x2cad9b0 |

**Inlined read.** In [0x2cad9b0,0x2cb1dff), the pointer at stack+8 saves the
outer future. Define F as outer+0x488. At 0x2cb0545 the nine bytes at 0x60f03a
are `EvmKvsMsg`. At 0x2cb0595..0x2cb0639 CL=1 selects the timed header.
EDX=4,000,000 is stored at outer+0x480, F+0x20 and F+0x28. Relative table
0x60ba38 dispatches F+0x48. States 3, 4 and 5 select timed header, plain
header and body at F+0x228, F+0xa5 and F+0x230. These are the same
relative offsets as in the standalone reader. The initial setup selects
state 3 on a suspended header. The presence of a plain-header arm does
not establish its reachability from this initialization.

The header call at 0x2cb0959 and timer slot at 0x2cb0986 follow
`tcp_bytes` and 40.0. The unsigned branch at 0x2cb0ca4 rejects when
F+0x28 is below the incoming u32 length. The error path uses alert slot
0x64e0b18, then template 0x449e2b for the returned error. The marker is
tested for equality with 1. On acceptance F+0x60/+0x68/+0x70 hold the
owned buffer triple, F+0x78 the completed count and F+0x80 the chunk size.
The chunk cap at 0x2cb0d20 equals this caller's admission limit. Thus a
valid nonempty frame needs one logical body operation even when the socket
needs several polls. Only an exactly 4,000,000-byte success reaches the
progress print through 0x2cafd7a. Label `tcp_read_exact` and 20.0 precede
the body timeout. Tag 3 returned by 0x2cafc09 selects suspension state 5.

The decoder call at 0x2caff94 uses F+0x28 and the owned span. Its result
feeds the previously unassigned observer at 0x2cb0078 through slot
0x64e7798 → 0x47855c0. The successful plain and decoded paths both reach
0x2cb015e → 0x26ff830 with the saved outer limit, mode byte and description.
This is distinct from the earlier [startup receive](../RE-012-node115-gossip-evm-receive/README.md)
at 0x2ad7140 which calls the standalone listener poll.

**Scope of the control.** A static expression projection after a ready
header checks lengths 0, 1, 3,999,999, 4,000,000, 4,000,001 and u32::MAX
with markers 0, 1, 2 and 255. Mutating the timer selector, limit,
strictness, marker, chunk cap or print threshold independently changes
24, 4, 4, 8, 4 and 4 cases respectively. This does not simulate socket
scheduling, actual buffer allocation, cancellation or decompression.

## Implementation and comparison

**Cleanup bodies.** The LSDA row for 0x2cafc09 lands at 0x2cb1ac3.
The row for 0x2cb0959 lands at 0x2cb1b50. Following straight-line code
and unconditional branches on successful cleanup gives these calls in order.

| Operation | Sleep | Measurement | Transfer |
| --- | --- | --- | --- |
| Body | 0x2c8b730 | 0x2c92270 | 0x2c91ef0 |
| Header | 0x2c8b730 | 0x2c92e50 | 0x2c92940 |

The prior catalogue described the four measurement/transfer FDEs as copies
with unverified destinations. [drops.py](drops.py) uses the separately
compiled [frame-read](../RE-012-node115-frame-read/) sections and their
RELA rows. The predictor reads no measured displacement. All six fields
per function come from the disjoint Sleep destructor 0x2c8b730, selected
by the two landing pads. The two scheduler Arc slots 0x64dfdc8 and
0x64dfdb8, both optional timer destinations 0x2ca0790, cleanup panic slot
0x64df4c0 and _Unwind_Resume PLT 0x63f0a50 are checked by role. The
three slots are RELATIVE and the PLT stub names the unwind import through
JUMP_SLOT. For each four-byte PLT32 or GOTPCREL field the signed operand is
referent − 4 − (start + offset). The predicted images are compared without
masks. [drops.json](drops.json) contains every source offset, witness,
displacement, result, LSDA call-site table and raw count.

| FDE | Before | Outside fields | After placement |
| --- | ---: | ---: | ---: |
| 0x2c91ef0 | 121/141 | 117/117 | 141/141 |
| 0x2c92270 | 112/132 | 108/108 | 132/132 |
| 0x2c92940 | 121/141 | 117/117 | 141/141 |
| 0x2c92e50 | 112/132 | 108/108 | 132/132 |
| Total | 466/546 | 450/450 | 546/546 |

Raw-equal bodies before placement 0/4, equal outside relocation fields
4/4, unequal after placement 0/4. Each of 546 single-byte low-bit flips,
24 independently shifted fields and four listener timer substitutions fails
the final comparison. These are existing dependency windows. The results
do not extend the first-party denominator. Full CFI, dynamic linkage,
callee equivalence and original Rust type identities remain open.

**Poll rebuilds.** [polls.json](polls.json) retains unplaced bytes,
selected call fields and observed helper extents from three builds of the
archived RPC probe, including its critical-message ABI stand-in. The
`base` variant takes the poll address. In `ht`, two async callers await
the frame and additional roots take the header and timed body poll
addresses. In `hti` the experiment also adds inline(always) to read_exact.
[callers.patch](callers.patch) applies only to the scratch copy.
All three builds reproduce all four drop bodies, their relocation shapes
and 64 bytes of call-site tables. These are three variants sharing a
dependency build. No repeated clean build of an identical variant was run.

| Variant | Bytes | Instructions | In sequence with RPC / 1,109 | In sequence with listener / 1,001 |
| --- | ---: | ---: | ---: | ---: |
| base | 6,078 | 1,112 | 1,061 | 587 |
| ht | 5,984 | 1,100 | 804 | 581 |
| hti | 5,984 | 1,100 | 804 | 581 |

No aligned-byte credit. RPC has 6,077 bytes and listener 5,454. The
registered 5,130-byte source stays unchanged. The sequence diagnostic
uses Python SequenceMatcher with autojunk disabled, collapses direct
branches to inside/outside and direct calls to outside, and omits RIP
displacements. Registers and stack slots stay significant. All three
candidates call read_exact three times and retain one Compression::record
field. The additional roots alone did not produce the listener's two
header calls and one timed-body call. Their standalone helper lengths
were 184 and 177 bytes against 517 and 497 on #115. Next test the
placement of the exact-read poll in a distinct codegen unit and verify
its actual call partition before comparing full reader sizes again.

## Reproduce

Run from the repository root with Python 3.12.14, Capstone 5.0.7,
pyelftools 0.33 and the verified artifact. The index is generated once
by `make fde-index`. Host Darwin arm64, Rust 1.95.0 (59807616e),
LLVM 22.1.2. No captured or generated executable runs.

~~~sh
p=research/work-items/RE-012-i3911-pair23-B-read-poll-roots
python3 -B "$p/verify.py"
python3 -B "$p/drops.py"
python3 -B "$p/polls.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/rebuild.py"
~~~

The last command needs the Linux x86_64-unknown-linux-gnu target,
the archived Cargo.lock package cache and patch. It stages only an
ignored temporary copy, reuses the [writer packet](../RE-012-node115-tcp-write-polls/)
Rust-only prefixed allocator and object-collecting linker, and compares
fresh post-LTO objects. Release, ThinLTO, overflow checks, one driver
and net-utils codegen unit, one build job, tcp-client, channels,
tcp-reports. The measured baseline resolved the local sys patch offline.
Subsequent builds used --locked. The reproduction script uses --locked
for all three with the verified same lock. Its staged Rust files,
manifests and lock were checked against the measured inputs. The build
commands and comparison ran separately during development. A repeat of
the entire temporary-directory driver was not run.

Change types: non-ui

Test results: [Offline log](offline.log) records the target, tool versions,
three release builds and comparisons. Verification of authentic inputs and
imports passed in the coordinated baseline run. Repository-wide tests and
catalogue checks were not run for this isolated packet.

Proof of change: The independent cleanup placement resolves all four previously
unverified destination sets and the caller census identifies the extra poll.

Runtime logs: [Offline log](offline.log), [observations](observed.json),
[cleanup predictions](drops.json), [retained probes](polls.json).
