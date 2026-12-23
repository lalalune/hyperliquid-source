# RE-001 #3906 LimitedWriter data identity

Does the complete fmt::Write object at 0x6482698 agree with a linked build of
the project adapter, including the method targets and write_fmt back edge?

Base bf0aa906413e5f939677e90712503e713629347f, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Local lalalune evidence ties #3906 to foundation in
../RE-001-node115-foundation-vtable-closure/README.md. Its vtables.tsv
lists this address and ../RE-001-node115-whole-foundation-proof already
checks method order and bodies. No research/data-windows JSON row intersects
[0x6482698,0x64826c8) on this revision. The data gap is valid. Issue author
and live status were unavailable offline.

## Evidence

- Change type is non-UI. Static comparison only. No executable was run from either build.
- Test results are in offline.log. Python 3.12.3, pyelftools 0.32,
  rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU binutils 2.42 installed.
  make doctor ran. make verify passed imports then stopped at the existing
  tools/elf_index.py packet digest mismatch.
- Replay from repository root with the authenticated FDE index present.
  build.sh contains the exact ThinLTO command. Use Python with assertions enabled.

```bash
set -eo pipefail
p=research/work-items/RE-001-node115-m-foundation-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" | diff -u "$p/offline.log" -
```

## Observed comparison

New evidence joins one entire Rust input section to the linked probe PIE
and stripped target, with candidate.json for coordinator review. table.bin
comes from the project build via the three R_X86_64_64 section references.
All 48 file bytes agree without masking. Header words are 0,16,8.
The remaining on-disk words are zero, so raw equality alone is insufficient.
Both linked images have exactly three R_X86_64_RELATIVE records inside
the extent. Linked symbol sizes agree with target FDE ranges.

| Offset | Project symbol | Target VA | Comparison |
|---|---|---|---|
|24|write_str|0x14cd3b0|73 raw|
|32|write_char|0x41c6bb0|251 raw|
|40|write_fmt|0x41c6cf0|19 with two resolved fields|

For write_fmt the only raw exclusions are disp32 at +9 and +15.
The LEA resolves to each image's own table. The indirect jump resolves
through the target GOT 0x64df6f0 to 0x1680500. The linked core::fmt::write
symbol matches all 448 bytes there. The adjacent preceding object at
0x6482668, its slots under the correct header, its char pointer alone,
a swap, a missing relocation and a size mutation all fail the same predicate.

## Inference and limits

The three linked method identities and self-reference support LimitedWriter
as the implementation. This does not establish unique Rust source provenance,
the concrete caller type, all downstream indirect targets, other tables or
whole-module equivalence. No registration or gate change. Linked addresses
in the log depend on the build toolchain.
