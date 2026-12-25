# RE-009 #3923 · Checkpoint collector and both cleanup placements

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f9da05f51bbdb6ffc24375b003743eac78660f8a` plus this packet.
Static offline evidence only. Change types include non-UI analysis and tests.

## Question and result

Can the storage consumers identify the iterator released on the ABCI
checkpoint filter's unwind edge without using that edge's operand?
The [maintenance comparison](../RE-009-node115-abci-maintenance-identity/README.md)
decoded destinations from the collector. Here the verifier predicts each
field from the Rust object and separate placements, then tests the target
bytes. All three windows already have comparisons. No new coverage credit.

| FDE start | Raw equal | Equal outside fields | RELA fields | Equal with placement |
| --- | ---: | ---: | ---: | ---: |
| 0x3d5dca0 collector | 712/784 | 708/708 | 19 | 784/784 |
| 0x3d54b40 retained prefix | 78/82 | 78/78 | 1 | 82/82 |
| 0x3d65110 input iterator | 115/123 | 115/115 | 2 | 123/123 |

Of 989 bytes, 905 agree raw. Four of the 88 field bytes already agree.
The 22 signed four-byte calculations account for the other 84 differences.
Previous work also compared the iterator and prefix
drop helpers. This run connects them to the actual symbols referenced by
the split collector object. It preserves all earlier results.

## Observations

* The call at 0x38c615e in the prune FDE at 0x38c56f0 reaches the collector.
  The verifier reads the ELF unwind header, actual FDE ranges and CIE
  encoding, requires complete instruction decoding and checks local jump
  targets. The input drop ends one path with an indirect tail jump at
  0x3d65179 through the unique sized release GOT slot.
* Searching .text for the compiler prefix up to the first relocation,
  requiring an indexed FDE of exactly the symbol size, then comparing the
  entire function including the predicted allocator fields gives one
  retained-prefix match and **22 input-drop matches**. The
  [storage path collector](../RE-009-i3910-checkpoint-paths/README.md)
  reached from 0x38c51f0 calls one of these twice. The
  [height restore](../RE-009-node115-exact-evm-restore/README.md)
  calls the same one once. Only 0x3d65110 satisfies both counts.
  This predicts the PLT32 at collector +772. Another matching function at
  0x153e2e0 fails that field. The shared allocation cleanup is consistent
  with consuming the same row layout. Original generic types remain unknown.
* The three format byte strings are unique in .rodata. A RELATIVE pointer
  to the engine path and length, line and column from the
  [diagnostic closure](../RE-009-node115-abci-closure/records.json)
  uniquely select the Location in .data.rel.ro. This models the native
  site engine.rs:557:17 in place of the probe's collector.rs:33:13.
  The referenced source metadata itself differs.
* Registered helper roles supply the formatter and library placements.
  Each corresponding complete FDE hash is checked. Two disjoint dispatcher
  warning calls select the same slot. Unique .got RELATIVE entries bind
  format_inner, is_file, warn and sdallocx. The dynamic jump slot named
  _Unwind_Resume selects its PLT stub. These are conditional symbol
  bindings. In particular the warning implementation and the full
  formatter dependencies remain open.

## Reproduction and tests

From the repository root with the locked maintenance probe dependencies
cached, run

```sh
p=research/work-items/RE-009-node115-close23-abci-proof
python3 -B "$p/verify.py" >work/close23-abci.log
cmp "$p/offline.log" work/close23-abci.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial offline build lacked anyhow 1.0.105. The prerequisite command
was `cargo +1.95.0 build --lib --release --locked --target-dir work/c23 --manifest-path research/work-items/RE-009-node115-abci-maintenance-identity/probe/Cargo.toml -j2`.
Replay uses offline Cargo with two jobs and the prior build_filter Rust
flags and sources. The prior extractor failed on a tuple diagnostic in
the current require function. This verifier reads STT_FUNC and SHT_RELA
with pyelftools independently. No existing files change.

[Raw log](offline.log) contains the complete object hex, field offset,
ELF kind (2 PC32, 4 PLT32, 9 GOTPCREL), addend, symbol without the
variable LLVM suffix, predicted symbol/stub/slot VA and expected little
endian bytes. The comparison computes S + A − P without patching either
image. Only RELA intervals are skipped for the nonfield count. The final
comparison skips nothing. Replays matched byte for byte. Controls reject
the 781-byte single-CGU object, a changed formatter displacement, changed
prologue, swapped formatter role and alternate iterator placement.
`make doctor` passed. On clean main `make verify` authenticated imports
then failed in verify_packets on the unrelated digest for
`src/node115-agent-erase-state/nonce.rs`. Full suite and CI untested.

## Scope limits

The mapped inventory's closure, crate map and nonpanic checkpoint evidence
all include 0x3d5dca0. Its exclusive end 0x3d5dfb0 is a different FDE.
Comparing historical inventory pairs with all live window pairs leaves
108 without equal endpoints (308,962 bytes), including 67 bracket leads
and 14 of 41 diagnostic rows. These are leads, not a module denominator.
None of the 16 supplied starts had a registered window. The JSON visitor
at 0x1f3d760 remains 2,112 versus 2,115 bytes. The prior whole-ABCI map
dispatch proof concerns other functions. This result leaves full caller,
data, unwind program, transitive dependency and whole-module identity
open. No gates or registries changed.
