# RE-010 #3925 | Backstop, mode and vault API writers

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 38d9142afe. Can typed Rust serializers reproduce the JSON mode,
MessagePack parameter and vault summary and equity writers with all
eleven target bodies erased during operand selection? Static comparison only. No new
windows, component denominator or acceptance request.

## Reproduce

Run at repository root on Linux x86-64 with fresh work/v27/{a,b,e,f},
the locked crates cached, rustc 1.95.0 (59807616e, LLVM 22.1.2),
cargo 1.95.0, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-liquidator
d=research/work-items/RE-007-node115-dex-registry-rmp-records
for dir in "$p" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
bash "$p/build.sh"
python3 "$p/check.py" >work/v27/liquidator.log
cmp "$p/offline.log" work/v27/liquidator.log
```

build.sh stages two pairs of that MIT probe with its existing serialize_f64
inline(never) control, rmp 0.8.14, rmp-serde 1.3.0, serde 1.0.229
and serde_json 1.0.154. Release ThinLTO, overflow checks, saved objects.
The e/f pair adds records.rs and retains the compact API writers for
Vec and borrowed Vec. No executable runs. Use --write to reproduce records.json and placed.bin,
then --register through tools/vaults_registry_i3925.py and make catalogue.
Cross-path replay ignores local symbol hashes and pre-placement frame
coordinates. The compiler bytes, numeric RELA fields, placed frames and
helper comparisons must agree. All seven object bodies match prior
mode-enum-json, dex-registry-rmp-records, perp-dex-state-json and
waves 2 through 4 census hashes. The SubAccountApi outer offsets
reuse the wave 4 layout. The two inner states remain opaque.

## Observations

Complete .text FDEs in ELF VA coordinates, exclusive ends. Counts are
equal bytes before placement, bytes outside relocation fields and
equal bytes after placement. Every placed body has one exact .text hit.

| Range | Raw | Outside fields | Placed | Caller |
|---|---:|---:|---:|---|
| 0x2bc5ac0..0x2bc5bed | 269 | 269 | 301 | 0x2bc6fd0 +164 |
| 0x44a2430..0x44a255d | 270 | 269 | 301 | 0x44a3bd0 +164 |
| 0x54a0510..0x54a063d | 273 | 269 | 301 | 0x54a1170 +164 |
| 0x44a38a0..0x44a3bc4 | 728 | 728 | 804 | 0x3d2efd0 +60 |
| 0x2bc6fd0..0x2bc7193 | 380 | 379 | 451 | 0x2ce4550 +90 |
| 0x44a3bd0..0x44a3d93 | 384 | 379 | 451 | 0x3d2c870 +90 |
| 0x54a1170..0x54a1333 | 384 | 379 | 451 | 0x5672250 +90 |
| 0x2ed7b10..0x2ed7cd6 | 390 | 386 | 454 | 0x2eb9880 +65 and +134 |
| 0x2ed8510..0x2ed8656 | 292 | 290 | 326 | 0x2ead5a0 +65 and +134 |
| 0x2f13010..0x2f13175 | 321 | 321 | 357 | 0x2ec0ff0 +220 and +294 |
| 0x2f135d0..0x2f13743 | 322 | 319 | 371 | 0x2eb4bb0 +65 and +150 |

Totals 4013 to 4568 raw. The earlier partial JSON placements had
404, 411, 410, 408, 306 and 333 matching bytes. The net change against the registry
is 4133 to 4568. Only 55 PC32, 77 PLT32 and thirteen GOTPCREL four-byte
operands were masked. Each starts zero in compiler output and receives
destination minus four minus field VA. The 24-byte CIEs and the 32-byte
(mode), 52-byte or 68-byte (API), 60-byte (JSON parent) or 76-byte (MessagePack) FDEs agree after placing the CIE pointer
and initial PC. No LSDA or vtable operand in these eleven bodies.

The 451-byte Rust JSON parent has 18 relocation fields. Its third
relocation identifies the specific LiquidatorMode symbol used here.
The three parents use m, half_life, max_slippage and
max_n_depositors, just like the MessagePack record. The source names and field types
in the probe are hypotheses, including Option<f64> and usize.

The independent records.rs probe uses the offsets reported by
RE-012-node115-vault-summaries-response. An initial derived summary
with name first and an ordinary Rust enum gave 454 bytes with no
masked hit. It put name at +0 and relationship at +24. A 32-byte
relationship at +0, name at +32, tvl at +56, time at +64, addresses
at +72 and +92, and the flag at +112 reproduce the full 120-byte
stride and field accesses. repr(C) controls offsets in this experiment.
It does not establish the original ABI. Decimal delegates to
collect_str to test the wire shape. Its formatting is unresolved.

PerpDexState uses the earlier BTreeSet and empty-vector skip inference
with an Address newtype in AddressName. The 371-byte SubAccountApi
probe passes the name, user and master at +168, +304 and +324.
The state arrays at +0 and +192 only model storage sizes for testing
outer calls. Neither array encoder is a recovered state implementation.
The outlined spotState call uses an inline(never) control.

## Placement inference and controls

The verifier blanks all eleven ranges before decoding the witnesses
listed below. The rules were developed from observed associations.
records.json preserves instruction sites, targets and object slots.
Capstone walks the indicated FDEs linearly. No global call graph claim.

* For each mode, the 361-byte action fields at 0x21f63f0, 0x4128260
  and 0x5270d40 supply x/e/d references. The 217-byte D/U writers
  0x28bb280, 0x44a7d60 and 0x4d7ff00 each call one 552-byte string
  helper and share a 142-byte reserve with their action field and
  201-byte hil caller. Substituting either other region's labels passes the
  mask and gives no raw hit. Three further masked hits at 0x27513e0,
  0x4207110 and 0x4d72960 have a/e/d and are rejected.
* The three 201-byte hil callers identify their JSON parents, 520-byte
  key writers, reserve, syntax and panic slots, panic text and location.
  The second mode callers 0x25b5f70, 0x47323c0 and 0x507c450 identify
  the mode destinations. Three 876-byte records supply the optional
  field call at +244. Three 426-byte writers share the +511 integer
  writer with them and call a 390-byte number writer. Separate 331,
  334 and 426-byte records select the end function and overflow
  location. See CONTEXT for addresses and records.json for edges.
  Lines 664:42 and 2022:9 of serde_json/src/ser.rs are consistent
  across copies through R_X86_64_RELATIVE. Cross-region location
  substitutions preserve masked equality but fail raw comparison.
  The three GOT destinations are checked through the same table.
* The two 714-byte hil writers at 0x2ce7240 and 0x5677610 and the
  399-byte writer at 0x44a0ca0 give the three m addresses. Of eight
  adjacent half_life/max_slippage pairs in .rodata choose the nearest
  to each m. The outer choices agree with both hil writers. The middle
  choice is a layout hypothesis. max_n_depositors is unique.
* For 0x44a38a0 use the same inferred middle key set. The
  middle action field supplies labels and growth helpers. The 578-byte
  fee writer at 0x44a1410 calls the same two 713-byte length helpers
  twice in order and one distinct 486-byte float writer. Its 1270-byte
  string helper also occurs in the 92-byte caller and 133-byte
  0x44fb370. The latter calls a 626-byte integer writer. The float and
  integer writers both use the predicted growth pair.
* For the API pair use 0x2ed8b10 (address/name), 0x2ed8120
  (validator/amount/lockedUntilTimestamp) and 0x2ed6430
  (quorumReached) for the typed field destinations, closing brace,
  syntax slot and growth. Both 285-byte callers reference their row
  twice and use that same reserve function. The adjacent
  vaultAddress/leader/tvl/relationship byte string, isClosed and
  createTimeMillis each occur once in .rodata. Choose the nearer of
  two equity strings to lockedUntilTimestamp, a pooling hypothesis.
  Of 430 55-byte FDEs only 0x2ed9040 references that relationship
  string via the displacement at +11. Its jump reaches 0x2ec0590,
  which calls the 581-byte relationship serializer at +186.
* For per-dex state the 809-byte 0x2f13180 writer supplies
  totalVaultEquity and leadingVaults, plus the 55-byte field wrapper
  0x2f15dc0 for perpsAtOpenInterestCap. The wrapper supplies its key
  and entry jump. The 401-byte sibling 0x2f13750 supplies name,
  subAccountUser, master and spotState for the subaccount writer.
  The clearinghouseState key and helper come from 0x2f13180.
  In both cases the two calls in the respective sequence writer
  and the common reserve target corroborate the assignment.
* Every low-bit change outside fields, shifted mask, shifted start
  and truncation fails. A low-bit change in any placed field passes
  the mask but fails raw equality. Swapping the outer regions' labels
  into the parameter writer also fails. The original unmodified
  compiler control without the inlining restriction is recorded in
  the dex-registry packet.

## Remaining gaps

41 of 56 direct helper comparisons, deduplicated within each writer,
match outside their own relocation fields. The JSON parents give
400 vs 232 for two optional field calls and 275 vs 258 for three
integer calls. Three helpers in the MessagePack
build differ in size. write_str is 1261 vs 1270, serialize_f64 is
59 vs 486 and write_uint is 788 vs 626. Both timestamp calls give 501 vs 396.
The cap entry gives 1529 vs 384 and the clearinghouse entry 2969
vs 384. All three 384-byte decimal comparisons differ at four
unmasked bytes each. Adding the per-dex and subaccount records
to the build changed the address entry from 384 bytes to a
418-byte masked match at 0x2ec45d0.
Ten distinct destinations
match separate RE-002 linked builds raw. Placing the four growth
calls in RE-007-risk-borrowed-f64 also gives all 486 bytes.
The 626-byte destination 0x3d517e0 remains a call-target inference.
Next recover its code generation and compare its width helpers.
For the API, test the 42-byte address buffer path and decimal
formatting against 0x2ec45d0 and 0x2ebfd30.
These separate builds do not establish one link, transitive helper
closure, full data layout or component identity.
