# RE-005 #3912 · Tagged twapOrder signing writer

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f0ec91e241` includes the Modify comparison used for ELF parsing
and the two independent helper witnesses. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: One previously uncovered FDE at `0x3c20f20..0x3c213bb`.
The call at `0x36b1f14` in Action::serialize carries the strings Action,
TwapOrder, type and twapOrder. This is the signing writer described by the
[earlier field trace](../RE-005-node115-twap-order-signing-writer/README.md).
The separate writer at `0x3c213c0` is outside this comparison.

Test results: [records.json](records.json) measures 1,056/1,179 raw-equal
bytes and 1,051/1,051 equal outside 32 four-byte RELA fields. One normalized
match, no raw match or unmatched candidate in the registered set. The
complete Rust STT_FUNC and FDE have the same extent as the node FDE.
The CFI instructions agree after removing trailing DW_CFA_nop padding.
The LSDA pointers are decoded independently. All 33 LSDA bytes agree,
including the 29-byte call-site table. No credit for the metadata itself.

Runtime logs: [offline.log](offline.log) covers clean builds, offline
tests and controls. Only local Rust tests ran. The captured ELF was read
statically.

## Observations and reconstruction

The writer checks the details niche at +0, then serializes twap. Nested
keys a, b, s, r, m and t read +0x48, +0x4c, +0x38, +0x4d, +0x40 and +0x4e.
The s field goes through the eight-place quantity formatter. The details
field is omitted for None. A separate nested serializer receives the
original pointer for Some. [driver.rs](driver.rs) uses the existing
Twap and TwapDetailsWire types. It reconstructs the six-field conversion
in the payload module. A separate synthetic flags struct supplies other
boolean keys to keep the last field writer generic. It has no claimed
node layout. Without those callers a 1,166-byte build specialized away
the final field name and length.

A trial with the alternative trading crate's decimal string formatter
matched the caller outside RELA but called a different 565-byte formatter.
That trial was discarded. This build imports the [RE-004 quantity
helper](../RE-004-node115-wire-qty-decimal-string/README.md) from committed
Rust and links vendored rust_decimal 1.36.0 through the action-dispatch
lock. Its complete 915-byte helper agrees outside relocations.

## Link checks and limits

[verify.py](verify.py) extracts the linked Rust body without changing any
operand. It checks all references in both images before accepting a build.

* Nine PC32 references check the complete struct name and eight keys.
* The 21 PLT32 fields include the out-of-line quantity formatter, boolean
  field and details serializers. Each of these three callees is compared
  over its exact FDE outside its own compiler relocations. The boolean
  field call is relative to the .text section symbol and requires both
  the section addend and the resolved function symbol.
* The [Modify packet](../RE-005-node115-wire-low-modify/README.md) supplies
  the two disjoint witness checks. The matching weight and order writers
  identify the remaining shared serializer and allocation calls in each
  image. The final unwind call must also resolve through a PLT jump and
  JUMP_SLOT to _Unwind_Resume.
* Both GOTPCREL fields reach the allocator through RELATIVE slots. The
  compiled symbol is _rjem_sdallocx and the node slot resolves to 0x635de30.

The helper checks are destination evidence only. Map, array, unsigned
writer and allocator implementations differ in extent. No recursive
helper, global data, CIE, whole-dispatch or component identity claim is
made. No gate change. The remaining spotDeploy call from the same
dispatcher needs a separate lower-partition comparison.

## Reproduction

Linux x86-64, Python 3.12 and Rust 1.95.0. [build.sh](build.sh) specifies
the locked offline dependencies, two fresh Cargo homes, 19 codegen units,
ThinLTO, optimization 3, overflow checks and --emit-relocs. Run from
the repository root. Full linked harness hashes may depend on the
checkout path or linker. The build compares both original ELFs here.

```sh
d=research/work-items/RE-005-node115-wire-low-twap
out=$(mktemp -d work/twap.XXXXXX)
CARGO_BUILD_JOBS=10 bash "$d/build.sh" "$out"
python3 -B "$d/verify.py" --build "$out"
python3 -B -m unittest -v tests/test_action_wire_low_twap_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

The --write switch regenerates the comparison and excerpt after the
two builds agree. Without --build the verifier replays the saved data.
