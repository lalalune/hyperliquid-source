# RE-009 #3910 · Can a linked exterior identify the checkpoint folds?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Storage. Static analysis only. No new registered window or gate change.

**Both +0x97 operands remain unresolved** at `0x3d4bb90` and `0x3d4be10`
when all three fold calls and all six incoming calls are withheld.
The withheld operand addresses are `0x3d4bc27`, `0x3d4bea7` and `0x3d4c127`.
The disjoint search found no additional pointer into a fold or dispatcher.
Twelve genuine Rust links realized all six fold orders with the same observed
scanner, decoder, dispatcher and encoder orders as #115. The twelve load
images agree outside the nine call operands and the 20-byte GNU build ID.

This falsifies a specific prediction from that exterior. The probe and node
have different overall layouts, bridge code and consumer placement. A
release-specific linker map, a disjoint callback or a better downstream
constraint could still distinguish them.

## What was withheld

[outside.py](outside.py) verifies the complete input digest before reusing
the erased view in [checkpoint-placement](../RE-009-i3910-checkpoint-placement/README.md).
It overwrites `0x3d4a1f0..0x3d4c310` and `0x125b3c8..0x125b644` with
`0xcc` in memory. That removes seven functions, their intervening padding
and their FDEs. The LSDA section stays unavailable. The unwind header
still locates the starts. Neither the target's nine operands nor an
upstream assignment or placed-byte record enters the comparison.

Four intact external callers identify the prefix and three typed scans.
The four calls are positive controls. Unplaced compiler bytes and relocation
shapes identify the three decoder bodies. Disjoint dispatcher → bridge →
consumer → encoder calls recover the three Rayon roles. This reuses the
[Rayon](../RE-009-i3910-checkpoint-rayon/README.md) and
[consumer](../RE-009-i3910-checkpoint-consumers/README.md) compiler records.
No restore-drop or inferred fold dependency participates.

## Search of the erased image

[outside.json](outside.json) records addresses, covering instructions,
positive controls, rejection counts and candidate hashes. Searches include
the interiors of all three 639-byte folds and all three 769-byte dispatchers.

* All 61,001 RELA addends and the dynamic symbol values miss those six
  ranges. In executable sections the scanner considers sliding unaligned
  32-bit absolute and relative fields, possible immediate trailers, short
  branches and rel16 XBEGIN. For candidate fields it tries every possible
  preceding instruction start within the x86 length limit.
* Of 188 potential instruction decodings, 155 stay inside one dispatcher.
  Another 29 start inside other instructions when decoded from an indexed
  FDE start. The four apparent incoming short branches at `0x3d9c4b8`,
  `0x3d9d45b`, `0x3d9d45f` and `0x3d9da77` overlap a jump, two LEAs and
  a call. The four remaining instructions are the expected scanner controls.
* Eight data sections are scanned at every byte position for image-,
  section- and field-relative 32-bit values. Five section-relative hits
  use a different base in actual code. At `0x40dcc02` the LEA materializes
  `0x7c11c0`, followed by signed word lookup, addition and indirect jump.
  All five targets are instruction starts in the surrounding function at
  `0x40dc9d0`. Two unaligned field-relative coincidences have no directly
  materialized base in the tested set.
* 77,250 possible bases come from RIP-relative LEA encodings and relative
  dynamic relocations into the eight sections. A bounded walk checked
  4,804,100 consecutive text offsets up through the first 256 words per
  base. A second, unbounded inverse search considers every base `A` and
  same-stride word `d[j]` at or above it with `A + d[j]` in one of the
  six ranges. All 113,855 pairs have an intervening word outside `.text`
  for at least one required entry of that table. The same search recovers
  all five entries of the positive jump table.

This excludes the tested contiguous signed-offset tables. Computed bases,
tagged or sparse layouts, dispatch through arithmetic and self-modifying
code fall outside this model. Linear FDE decoding alone cannot disprove an
overlapping-instruction control flow.

## A fixed-metadata counterexample

The [earlier order matrix](../RE-009-i3910-checkpoint-placement/order/README.md)
found sensitivity to changing metadata. Its links did not jointly match
the decoder and dispatcher orders of #115. Here [experiment.py](experiment.py)
moves the parallel collection into one always-inlined `partials` method.
The separate non-inlined `Batch::apply` consumes the partial vector
through the same serial fold. Its impl has three generic type parameters `T,F,G`
and its method two parameters `K,V`. Permuting their declaration order
gives 3! × 2! ordinary Rust sources. Names, type uses, arguments, bodies,
the closure owner and the metadata stay fixed throughout the twelve links.
No linker scripts, symbol assignments or binary edits are involved.

The preliminary [metadata sweep](metadata.tsv) is explicitly a search
over synthetic compiler inputs. It used unoptimized IR to find links
conditioned on the disjoint scanner, decoder and dispatcher orders.
Nine of 320 inputs predicted those orders. We used `fp-68`, the second
joint hit. Its two-parameter prototype changed fold order, while the first
joint hit `fp-38` left it unchanged. [split.tsv](split.tsv) records the
twelve IR cases in declaration order. Only the final linked code supports
the counterexample.

Read each order from low to high address, with `s` for slot, `a` for
account and `c` for contract.

| Family | #115 exterior | All twelve probe links |
|---|---|---|
| Three typed scans | sac | sac |
| Decoders | sac | sac |
| ParallelExtend dispatchers | acs | acs |
| Bridges | asc | csa |
| Row consumers | sca | inlined |
| Encoders | acs | acs |
| Folds | withheld | acs ×3, asc ×1, cas ×2, csa ×1, sac ×2, sca ×3 |

[compare_links.py](compare_links.py) reads each genuine ET_REL definition
and matched PIE symbol. The original [capture.py](../RE-009-i3910-checkpoint-placement/capture.py)
checks complete compiler sections, fields, CIE references, FDE extents
and LSDA. All twenty parent role records agree in unplaced code and
relocation shape. This includes a shared prefix/slot decoder. For unwind
comparison only the checked, object-relative CIE backpointer at FDE +4
is removed. The seven selected frame records retain their remaining bytes.
The probes keep scanners, decoders and folds in CGU 2, dispatchers in CGU 7
and bridges in CGU 9. ELF calls are decoded directly and checked against
the corresponding compiler relocations and typed destination symbols.

[links.json](links.json) retains the exact per-link digests, symbol names,
field bytes, targets and code-byte differences. Relative to the first
`TFG-kv` link, `TFG-vk` changes 16 code bytes. In every variant, all changes
to the 756,960-byte `.text` are within the same nine four-byte operands.
Each of those operands takes three different values over the twelve links.
The three private fold symbols change. Symbol and string tables are outside
the load segments. The linker-generated build ID also changes even between
links with identical code and different private names.

All four PT_LOAD segments keep their headers, file sizes and zero-filled
tail lengths. Byte comparison of their 1,023,673 file-backed bytes removes
only the nine rel32 fields and the 20-byte build-ID payload. This covers
padding, GOT, runtime relocations, read-only data and all unwind sections.
The common projected SHA-256 is
`13c3c2edd4754a4876fb2f838e0069119c9308f00e0b21f9c20b23de4f9cc0b7`.
This equality is between generated probes. Their 1,022/1,038/1,022-byte
bridges in slot/account/contract order inline the consumer, unlike the
790-byte bridges of #115. Scanner-to-fold distances, helper and encoder
bytes, external data, native linkage and whole-ELF equality remain open.

## Replay

Run from the repository root. See [environment.log](environment.log)
for Rust, LLD and Python versions. The three Python package versions
are NumPy, pyelftools and Capstone, in that order.

```bash
p=research/work-items/RE-009-i3910-fold-proof
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/outside.py" | cmp - "$p/outside.json"
python3 -B "$p/verify.py" | cmp - "$p/verify.log"
```

[verify.py](verify.py) recomputes the role relationships from the recorded
ledgers and rejects ten corrupted controls. The strict rebuild also needs
the locked crates available offline, an x86-64 Linux host, libclang and
a fresh work directory. The recorded source root was
`/home/user/storage-1223/fold-proof-3910`. A different source path can
change Rust's dependency metadata, compiler ordering and build IDs.
A different order must be reported as a failed reproduction.

```bash
out=work/fold-proof
export LIBCLANG_PATH=/usr/lib/llvm-18/lib RUSTUP_TOOLCHAIN=1.95.0
export RAYON_NUM_THREADS=1 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
nice -n 19 bash "$p/prepare.sh" "$out"
nice -n 19 bash "$p/links.sh" "$out"
python3 -B "$p/verify.py" "$out/links.json"
cmp "$out/links.json" "$p/links.json"
```

Optional IR replay uses the same prepared dependencies. The stage directory
inside the chosen work directory is reused.

```bash
python3 -B "$p/select_ir.py" "$out" 0 320 | cmp - "$p/metadata.tsv"
python3 -B "$p/select_ir.py" "$out" 68 69 --split | cmp - "$p/split.tsv"
```

[replay.log](replay.log) records the second full link matrix on Boat 09.
The same locked Cargo dependencies were reused and the rows crate was rebuilt.
Both passes produced identical `links.json` with SHA-256
`73f251424c453618eba20fcbf7a4a31e4fda5545d7620eab914db5d2c0953e0a`.
The [offline audit](audit.log) checked the input hashes and compared the
erased-image report, verification log and twelve-case IR output byte for byte.

The synthetic link probes permit unresolved native symbols and are never
executed. Two normally linked [unit-test runs](tests.log) each passed
three synthetic tests covering malformed rows, original code length, key
order, partitioning, lane wrap and saturating counters. No captured node
execution, native DB handle, networking or chain actions were used. The
probe derives from the MIT checkpoint-placement sources. Its
[dependency notices](../RE-009-i3910-checkpoint-scans/NOTICES) apply.

