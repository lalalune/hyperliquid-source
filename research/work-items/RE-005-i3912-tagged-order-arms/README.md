# RE-005 #3912 · Four tagged Action serializers

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `694c0768913f165e9e7c7856ad2a987f493ee7f6`. Static analysis only.
Can a small tagged enum reproduce the missing rmp arms of the dispatcher at
0x36b1600, including the outlined optional fee write and distinct retracement calls?

Only three comparisons contribute new windows. The following ELF VAs already
have node115-dcopy rows in exact-copies-differing-callees.json on fd44fbf7cf
and are retained here solely as independent checks of the selected builds
and their call targets.

0x46c9b70

## Observations

All addresses are ELF VAs with exclusive ends. Each row covers one entire
`.text` FDE, called with the payload at +8. The call block loads Action,
the Rust variant name, type and the wire tag. See `census.json` for its bytes,
literal VAs, call operands, CFI programs and original comparison offsets.

| Wire tag | Dispatch call | Extent | CGUs | Raw equal | Equal outside relocations |
|---|---|---|---:|---:|---:|
| createVault | 0x36b2b31 | 0x46c8ad0..0x46c8ca6 | 6 | 412/470 | 410/410 |
| cancelByCloid | 0x36b25d1 | 0x46c9b70..0x46c9d50 | 6 | 437/480 | 436/436 |
| trailingStop | 0x36b3f6f | 0x46d3da0..0x46d4186 | 7 | 892/998 | 890/890 |
| liquidate | 0x36b31e6 | 0x46db740..0x46dba09 | 7 | 617/713 | 617/617 |

* CreateVault tests the word at +0. Zero skips maxUsdcFee. Otherwise the
  argument at +8 goes to 0x471aea0 with the key and discriminant 1. The
  preceding two strings and two unsigned words are always emitted.
* CancelByCloid uses the byte at +0x18 to select one or two payload fields
  (cmp/sbb at 0x46c9b92). After cancels, false skips f. True passes marker
  0xc3 to 0x3d52310 and checks buffer capacity.
* TrailingStopOrder writes seven entries including the tag. The dword at
  payload +0 selects px for 1 and pct on the other branch. Both calls
  (0x46d3fe1 and 0x46d40d7) reach 0x41a8710. The final field at +0x38
  goes to 0x471b130, which writes activationPx and emits nil for absence.
* Liquidate formats 20-byte addresses at +0x20 and +0x34 through GOT
  0x64e4d08 (R_X86_64_RELATIVE to 0x2eabb50). The nested request uses
  Isolated/asset or Cross/liquidator_to_assets. The two field serializers
  at 0x4127f90 and 0x41287b0 have distinct rebuilt bodies.

## Implementation and inference

The MIT driver uses the existing node115-alt-trading-action-serialize payloads
for CancelByCloid and Liquidate. CreateVault and TrailingStopOrder use local
derived types. The two string newtypes are a code generation hypothesis.
Sharing one merges the two calls and shortens the six-CGU control to 993 B.
The six optional integers in Other exercise the same generic field writer.
With five, CreateVault specializes the final key and shrinks to 453 B.
Other has no inferred node counterpart. The enum is a subset, with no
claim about its in-memory discriminants or the original CGU partition.
Seven CGUs also match trailingStop with fewer helper differences than six.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, pyelftools 0.33,
GNU nm, rustc and cargo 1.95.0. Use fresh output paths. The existing locked
RE-010 rmp 0.8.14 harness supplies serde 1.0.229, rmp-serde 1.3.0 and
tikv-jemallocator 0.6.0. The driver uses ThinLTO, opt-level 3, overflow checks,
and saved objects. No executable is run. See build.sh and offline.log.

```sh
p=research/work-items/RE-005-i3912-tagged-order-arms
bash "$p/build.sh" work/final-a
bash "$p/build.sh" work/final-b
python3 -B "$p/census.py" --builds work/final-a work/final-b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Add `--write` to the two-build comparison to regenerate bodies.bin and
census.json. For registration run `python3 -B "$p/register.py"` and
`make catalogue`. This uses register_census_delta for overlap checks and
pins, then shard_byte_windows for the three new rows only.

## Results and limitations

Four previously uncompared functions, 2,661 B. Zero raw-identical, four
relocation-qualified, zero unmatched in this selection. Both clean builds
agree on unlinked bytes, all 77 four-byte PC32/PLT32/GOTPCREL fields and
their bindings. The linked copies agree outside the same operands. Whole
CIEs and FDE lengths, ranges and instruction programs agree after excluding
CIE distance and initial PC. No LSDA or vtable dispatch in these arms.
Controls flip all 2,353 unmasked bytes individually, change each masked
destination and truncate each extent. Target bindings are checked separately
because the masked comparison alone accepts a changed displacement.

For context the helper records compare complete symbol lengths to target FDEs
and check non-relocation bytes when aligned. All aligned helper comparisons
pass, including both compiled newtype variants sharing the same target.
No helper is counted here. Rebuilt/target lengths still differ for write_uint
1966/626, six-CGU write_str 1115/1270, six-CGU reserve 127/142,
the cancels collection writer 931/935 and to_hex_raw 558/398. Transitive
calls, global placement, complete error behavior and whole-component identity
remain open. Next isolate the 0x419bf60 collection writer difference and
check its element serializer. No gate change.
