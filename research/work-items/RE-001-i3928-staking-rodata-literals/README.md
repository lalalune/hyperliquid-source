# RE-001 #3928 · staking: Rust literal sections at PC32 references of staking packet builds

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.
Partial: this closes some literal data referenced by registered code. It does not close the
staking data, the .data.rel.ro records (Locations, vtables), the .got slots or the relocation gates.

## Question

Which complete read-only literal sections, referenced by registered code, can be reproduced from
the staking packet builds that already reproduce that code?

## Method

[collect.py](collect.py) reruns the 68 build commands of
[RE-002-i11364-staking-unwind-115/capture/builds.json](../RE-002-i11364-staking-unwind-115/capture/builds.json)
(the same commands and object hook as its capture.py) in a scratch git worktree and keeps every x86-64
object, including rlib members, under `<out>/b<100+k>`. [replay.py](replay.py) loads `compare()` of
[RE-001-node115-rust-literal-rodata](../RE-001-node115-rust-literal-rodata/README.md) unchanged and gives
it those objects, as [RE-001-i3925-vaults-rodata-literals](../RE-001-i3925-vaults-rodata-literals/README.md)
does. Same rules: the compiled function equals its registered window except zero-filled relocation
fields; the literal is a whole unmerged `.rodata.*` input section (ALLOC, no relocations, at least
8 bytes) reached by a PC32 field; the whole payload equals node #115 without masks, differs one byte to
either side, and three bit flips per section are detected. Sections already registered are skipped.
Each section goes to the component (and dependency tag) of its first matching consumer window: one
consumer, not exclusive ownership. The only change to the upstream code path is that its `require`
is given `bool(condition)` (tools/byte_progress.require now insists on a bool).

## Result (see [offline.log](offline.log))

- 446 new data windows, 11,618 bytes, all raw-equal, from 285 consumer windows; 436 reached by LEA,
  10 by MOVUPS. 168 distinct payloads. 35 further sections of the same builds were registered first by
  RE-008-i11363 data-object harnesses (shard i11363-data-objects-harnesses-w1) and are skipped.
- By consumer owner: foundation 136, staking 84, dex-registry 57, abci 49, exchange 29, assets 26,
  fees 18, bridge 15, action-wire 8, orderbook 7, vaults 6, evm 4, consensus 3, risk 2, info-api 1,
  transport 1. Dependency-tagged rows keep the tag of their consumer (shards `dep-*-staking-literal.json`).
- [RE-008-i3928-staking-data-referents-115/census.py](../RE-008-i3928-staking-data-referents-115/census.py),
  before and after on the same main: staking .rodata referents covered 584 -> 697; staking-only covered
  527 -> 584 (of 896); staking data windows 605 -> 689. .data.rel.ro and .got coverage unchanged.

## Negative results

- 16 of 68 builds exit 1. Most are packet verify.py scripts that stop on input drift after compiling;
  their objects are kept. RE-001-i3928-core-logic-wave3, RE-008-staking-json-state and
  RE-002-node115-vendored-p16-json-readers keep no object.
- Builds without a count in the result give no new section (their literals are already registered,
  merged into string pools, or not referenced).

## Reproduce

From the repository root, Linux x86-64, rustc/cargo 1.95.0, Python 3.12 with Capstone and pyelftools:

```bash
git worktree add --detach "$TMPDIR/wt" HEAD
python3 research/work-items/RE-001-i3928-staking-rodata-literals/collect.py "$TMPDIR/wt" "$TMPDIR/lit"
python3 research/work-items/RE-001-i3928-staking-rodata-literals/replay.py "$TMPDIR/lit"
python3 -m unittest tests.test_staking_rodata_literals_115
```

Registration used `replay.py <out> --register`, which writes [compiled.bin](compiled.bin),
[records.json](records.json), the `*-staking-literal.json` shards and the evidence digests in
`research/data-windows.json`. The test needs only the committed files and node #115.
