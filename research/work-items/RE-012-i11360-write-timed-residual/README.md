# RE-012 / issue #11360: classify the in-tree `write_timed` residual

- Component: `transport`, Linux x86-64 node #115.
- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `9c32856014d146f746bbbfbf3deb8b4d1d71eb5a`.
- Bounded question: which instruction regions and inlined helpers distinguish the
  4,755-byte in-tree candidate from PR #11509 from the separately matched
  standalone model in `RE-012-node115-tcp-write-polls`?
- Result: complete negative structural comparison. No new match, byte-window
  registration, progress gate, transport rewrite or live behavior is claimed.
  PR #11509 and its head are unchanged.

## Inputs and target control

The candidate body is `cdd594aa3a1e23690d24dffd71199c46a0bb4a01049e985d0b1b411c8acbc7a4`.
Its source driver comes from commit
`c82559b5cdf840727cb9a9b982dcf40e609a4778` (PR #11509), with the lockfile
resolved against this packet's current-main path dependencies. The original PR
object SHA-256 is
`00181d3fef6104c36349962bbb0307cfdc3c754b1368f54d43a7bcdd133f61c5`.
The two current-main objects have SHA-256
`2ee44ccc6d11bb441dffab7cbc6b94488301e2215f47bd79d6b44752f1e70199`.
Crate-symbol hashes and the whole-object digest differ between those two object
contexts; the function body and every measured structural result are identical.

The matched standalone body is
`c5c56f94428ba94c0ac31bf10775d43af3954f433984e7af3b70a86d3cb118b2`.
Its two current-main objects have SHA-256
`a6956e4fe6e75c3d8ff849e745b4a79e04cf4cde0f7b462157bf83dd3a7e9227`.
The replay revalidates its complete native placement: 4,277 raw-equal bytes,
118 relocation fields, two TLS relaxations, 67 one-to-one referents, 47 equal
LSDA rows and placed-body SHA-256
`2bf6ed624f7fb94712c9834aff1dabd860f718c380e11ab5812642eba3ce09cb`.
The candidate does not match the native body after masking its recorded fields.

Both models were built twice. Body bytes, relocations, disassembly, CFG rows,
relocated-call rows and LSDA rows agree between repeats. The fresh-object replay
requires exact equality with the committed records.

## Residual classification

| Measure | In-tree candidate | Matched standalone |
| --- | ---: | ---: |
| Body bytes | 4,755 | 4,755 |
| Disassembled instructions | 938 | 914 |
| Basic blocks | 139 | 129 |
| Internal CFG edges | 152 | 141 |
| `call` instructions | 89 | 80 |
| Relocation fields | 120 | 118 |
| LSDA call-site rows | 51 | 47 |
| Relocated unwind-bearing calls | 10 | 5 |

The CFG uses direct internal branches, conditional fallthrough, and
`ret`/`ud2`/`hlt` terminals. Calls do not split blocks. No basic-block extent is
shared at the same body offset. No LSDA row is shared, even under multiset
comparison; row zero is candidate `[252,10,0x767,0]` versus matched
`[195,10,0x7cd,0]`.

Only 442 byte positions are raw equal. Masking the union of both objects'
four-byte relocation fields and GOTTPOFF opcode triplets leaves 3,864 compared
positions: **233 equal and 3,631 different**. The 891-byte union mask is large
because the two layouts place fields at different offsets; it does not map
operands or imply semantic equivalence. `records.json` preserves all 730
contiguous masked/equal/different body segments, including all 359 different
segments. The candidate is neither raw-equal nor union-masked-equal to the
matched object.

A deterministic `SequenceMatcher` alignment over mnemonics aligns 776
instructions into 78 equal runs, with 79 non-equal runs (28 insertions, 32
deletions and 19 replacements). This is a navigation and coverage aid, not a
claim that aligned instructions are semantically equivalent. The complete
instruction bytes/text, block successors and alignment spans are retained.

The cleanup residual has concrete helper identities. The candidate has five
relocated `Option<tokio::runtime::Timer>` drop invokes versus two in the matched
object, and three relocated Arc `drop_slow` invokes versus one. Together with
one `anyhow` conversion and one `duration_from_seconds` invoke on each side,
these account for the 10-versus-five relocated unwind-bearing calls. Other call
sites account for the net four-row LSDA difference. The candidate also has
additional direct `anyhow` conversion and drop-glue paths, while the matched
object has distinct specialized `Timeout` and `measure` drop glue. Thus the
residual is not only register allocation, relocation operands or equal-sized
padding: cleanup CFG and unwind structure differ throughout the body.

## Reproduce and validate

Run from the repository root on Linux x86-64 with Rust/Cargo 1.95.0, GNU
binutils and the locked crates cached. Builds use `--offline --locked`; no
resulting model or captured target is executed.

```sh
bash research/work-items/RE-012-i11360-write-timed-residual/reproduce.sh
python3 -B research/work-items/RE-012-i11360-write-timed-residual/replay.py
python3 -B -m unittest tests.test_transport_write_timed_residual_115 -v
(cd research/work-items/RE-012-i11360-write-timed-residual && sha256sum -c MANIFEST.sha256)
```

`reproduce.sh` builds both models twice and runs fresh-object replay without
writing records. `link.sh` translates rustc's bare ld options for host build
tools and delegates only the final matched link to the existing object-retaining
stand-in. It does not change compiler code generation. To regenerate rather
than check the records, append `--write` to the documented four-directory
`replay.py` invocation in that script.

Nine unit tests pass. They revalidate native placement; reject candidate and
matched body corruption, CFG edge tampering, relocated-call tampering, complete
LSDA-row tampering, alignment deletion, mismatch-segment tampering and summary
inflation; and pin the Arc/Timer cleanup classification. Instruction records
cover every body byte, alignment spans cover every instruction, and body
segments partition all 4,755 positions.

## Remaining binary-backed question

Which source-level wrapper/drop instantiation or codegen partitioning causes the
candidate's extra Arc and `Option<Timer>` cleanup invokes and lacks the matched
object's specialized `Timeout`/`measure` drop glue? A future bounded probe can
compare the corresponding pre-link IR and inlined helper instances for those
specific regions. This packet does not establish a source fix, instruction-level
semantic mapping, complete greeting/transport behavior, or a new byte match.
