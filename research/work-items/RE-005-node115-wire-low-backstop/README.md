# RE-005 #3912 · Backstop liquidator mode enum visitors

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1e5b3c2204`. All target addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [reuse audit](../RE-005-node115-reuse-callee-audit/table.json)
records two withdrawn GovChoice visitors. The first call of each goes to
a different EnumAccess::variant_seed than the old comparison assumed.
The old targets were 0x1fa4a20 and 0x1fa9ba0. The actual targets are
0x1fa3be0 and 0x1fa11f0. Four references in the first and two in the
second resolve to 0x644d230. Its three RELATIVE pointers resolve to
0x60c981 through 0x60c983, each with length one. The names are e, x, d.

Those names in order support Hip3BackstopLiquidatorMode, used by field m of
SetHip3BackstopLiquidatorParams in the [Rust reconstruction](../../../src/node115-alt-trading-action-deserialize/src/vote_global.rs).
[driver.rs](driver.rs) instantiates the enum with JSON and MessagePack
readers through an internally tagged synthetic wrapper. The wrapper only
induces the serde Content path. Its keys and layout have no node claim.
The mode name is inferred. The verified objects are the two visitors.

Test results: [records.json](records.json) measures two complete FDEs,
both normalized matches and neither a raw match. No unmatched visitor
in this pair. The code, range and unwind program comparisons use each
visitor's own linked STT_FUNC. Neither has an LSDA.

| Node #115 range | Raw equal | Equal outside RELA | Fields | Seed size |
| --- | ---: | ---: | ---: | ---: |
| 0x2b959b0..0x2b95af6 | 303/326 | 298/298 | 7 | 1079 |
| 0x2b95cd0..0x2b95ebf | 461/495 | 451/451 | 11 | 833 |

Runtime logs: [offline.log](offline.log) includes two offline builds,
Rust tests, comparisons and mutation checks. Only the local Rust tests
were executed. The captured artifact was read statically.

## Destination checks

[rebuilt.bin](rebuilt.bin) concatenates the original linked function
excerpts in table order. Only four bytes per .rela.text field are masked.
[verify.py](verify.py) checks the call or RIP-relative addressing mode
in both images, each linked symbol and addend, and each actual destination.

* The 12 PLT32 calls resolve to the two distinct seeds, Content drop at
  0x21d8eb0 and invalid_type at 0x21df140 or 0x21df0a0. Each destination
  agrees over its own FDE outside its compiler relocation fields. Both
  seed string tables are decoded on both sides.
* Two PC32 references index separate four-entry relative jump tables.
  All eight entries must select the same function-relative instructions.
* Four PC32 references resolve to the unit Expected vtable at 0x6427908.
  The drop, size and alignment words are 0, 0, 1. Its RELATIVE formatter
  at 0x26a1760 matches the linked Expected::fmt including the text unit.

The verifier rejects changes to every visitor operand and relocation kind,
and mutations at each unmasked byte. Tests also substitute both previous
GovChoice targets and corrupt the enum table and vtable. No credit for
the helpers, recursive call targets, tables, CIE or wrapper. The remaining
vote drop and serializer copies need independent evidence. No gate change.

## Offline reproduction

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64.
The [build script](build.sh) uses the existing offline RE-010 decoder
manifest and lock, separate empty Cargo homes and target directories,
16 codegen units, ThinLTO, optimization 3, overflow checks and --emit-relocs.
Full ELF hashes can depend on the checkout path and linker.

```sh
d=research/work-items/RE-005-node115-wire-low-backstop
mkdir -p work
out=$(mktemp -d work/backstop.XXXXXX)
CARGO_BUILD_JOBS=6 bash "$d/build.sh" "$out"
python3 -B "$d/verify.py" --build "$out"
python3 -B -m unittest -v tests/test_action_wire_low_backstop_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Without --build the verifier replays the saved data against the target.
Use --write with --build to regenerate the archive and record after both
ELFs agree.
