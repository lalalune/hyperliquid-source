# RE-006 · #3917 · Which scalar does the pretty u/n writer serialize?

Bridge, Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`, checked for overlap at
`8bf9867cbffe32a5f335b85e251438a00fc1a71a`. MIT static evidence.

**The wire scalar is u64.** The pretty writer's `n` corresponds to reader
aliases `n` and `nonce`. The strongest first-party file attribution is
`l1/src/bridge2.rs` for the holder. The declaration site of UserAndNonce
and any transparent Rust wrapper remain unknown.

## Evidence

[Offline trace](offline.log) gives instruction bytes and dynamic relocation
addends. The new evidence joins the reader to the writer by field, map
offset and row, then checks the same three offsets against source locations.

* At 0x40b6f17 the relocated slice at 0x647b430 names Bridge2 with 15
  elements. Its map reader call at 0x40b69eb returns into rsp+0x140.
  The first word goes to +0x380, tested at 0x40b76e2 before the
  27-byte finished_withdrawal_to_time diagnostic. The four words saved
  at +0x3c0 go to +0x5c8 at 0x40b84aa..0x40b84c2. The 488-byte memcpy
  at 0x40b7c02 starts at +0x428, placing that field at **+0x1a0**.
* The call chain 0x3c96400 → 0x379f540 → 0x3f50380 → 0x40002b0
  reaches the reader whose length diagnostic at 0x647b4c0 names
  UserAndNonce. Its visitor at 0x647fbc0+24 resolves to 0x44dcc90
  and independently prints the 19-byte name. The one-byte compare
  against 0x6e and the five-byte comparison against little-endian
  0x636e6f6e followed by 0x65 both select 0x40007bc. They share the
  +0x70 duplicate flag, parser call at 0x4000837 and +0xa8 result.
  The missing and duplicate diagnostics both use one byte at 0x7c1b67.
  The successful qword goes via R15 to result+8 (after the result tag),
  reloaded at 0x3f504b1. The other branch accepts u or user.
* In 0x3ef2dc0 the signed case tests the sign bit at 0x3ef2eac.
  The negative-value path at 0x3ef2f1f and type error at 0x3ef2ec9
  load distinct visitor tables. Both +24 relocations resolve to
  0x38db960, which supplies exactly three bytes at 0x94518c, **u64**.
  This disambiguates the scalar independently of the previous Rust probe.
  At 0x44d47dc the writer loads the entire first qword after emitting n.
  The decimal callee 0x43cdf40 uses unsigned comparison and multiplication.
* At 0x3c2f711 the outer writer passes receiver+0xba0 to 0x3d2dcb0,
  which writes bridge2 and calls 0x44d27a0. The three
  [previously traced paths](../RE-001-i3917-bridge-row-placement/paths.log)
  for +0x80, +0xb8 and +0x1a0 terminate at 0x44d46b0.
  Independently, 0x2c02e03 adds 0xba0 before the indirect call through
  0x64e7a68 to 0x44d7b10. That body uses the same offsets. Two 16-byte
  loads from rsp+0x68 and +0x78 feed copies at +0xd0 and +0x150.
  The first two collections receive the same 32 bytes with R8 locations
  0x648c3d0 and 0x648c3e8, both relocated to the 17-byte path at
  0x43e33a, lines 177:40 and 178:45. The third receives the +0x150
  copy at 0x44d7edd. This is a layout inference across functions.
  The leaf itself cites only vendored serde_json/src/ser.rs at
  2022:9 and 2032:9 (build prefix omitted).

## Comparison and replay

[Baseline](baseline.log) rechecks the archived unplaced Rust section
and placed candidate against the full 770-byte FDE. Raw equality stays
696/770 before placement and 770/770 after. All 74 differences lie
inside 20 four-byte fields, leaving 690/690 fixed bytes. The
[peer proof](../RE-001-node115-bridge-writers-dec27/README.md) already
covers placement. No new byte credit, masks, build or independent link
claim. A second writer build would not distinguish erased type names.
Under [R1 and T3](../RE-001-node115-ownership-rules/rules.md) retain
probable Bridge. No registry or gate change. An exact declaration needs
a type-specific source location. Other holders and helper closure remain open.

From repository root on Darwin arm64 with Python 3.12.14, Capstone
5.0.7 (Intel x86-64) and pyelftools 0.33, reading artifacts/node/115/hl-node
as data only. The replay decodes 26 complete FDEs, prints selected sites
with --print offline or --print baseline, and by default checks both logs.
Six in-memory substitutions test the visitor, path pointer, decimal
destination, alias, map displacement and row register independently.

```sh
p=research/work-items/RE-006-i3917-compiled-44d46b0-115
python3 -I -B "$p/replay.py" .
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
