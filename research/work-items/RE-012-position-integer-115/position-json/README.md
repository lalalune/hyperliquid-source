# RE-012 #3921 grouped position to clearinghouseState JSON

Info API, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 1fab57acdd1c3e1e8f07da296c2846ce9c0ff9f3. Independent MIT Rust
src/node115-position-integer/position_json.rs supplies the missing
0x2f06b30 callback to ../clearinghouse-json on actual grouped rows.

## Evidence

Change types: non-ui

Proof of change: the previous replay used a probe object per position.
The new driver retains ../clearinghouse-query's input construction and
query call and feeds successful responses to write_json. No placeholder
positions. The parser, HTTP dispatch and native async task are outside
the replay. ELF VAs below refer to the recorded readelf FDE extents
and complete GNU disassemblies in offline.log.

* 0x2ee2114 in the parent packet reaches 0x2ec9e60. Its tail at
  0x2ec9f1a enters 0x2f06b30. The coin at +32 uses 0x2ec25a0 and
  0x2ecabd0. Two relocated tables select short escapes and lowercase
  hexadecimal. UTF-8 validity is a precondition. Bad input returns
  a host error.
* Size at +72 precedes leverage at +56. 0x2ec2b7a transfers to
  0x2f061b0. A zero low byte selects cross. Otherwise isolated adds
  rawUsd at +64 after value. Both read +60 through the unsigned
  dword path to 0x2ede440. No assertion about valid high tag bits.
* Entry and liquidation options at +0 and +16 share 0x2ec4170.
  0x2ec4216 checks presence, then passes +8 to 0x2edf980 or stores
  literal null at 0x2ec424c. The intervening fields read +80, +88
  and +96. Margin used comes from +104. 0x2f071e0 passes +136 to
  0x2ec0710 as an unsigned byte. 0x2f070e0 passes +112 through
  0x2ec9860 to 0x2f182e0 for three consecutive funding doubles.

## Reproduce from repository root

    p=research/work-items/RE-012-position-integer-115/position-json
    python3 "$p/check.py" | cmp - "$p/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/position_json.rs "$p/driver.rs"

Runtime logs: offline.log contains tool versions, static records,
raw examples, source and combined driver hashes, frozen fixture
digests and deltas. Only synthetic Rust runs. Same direct builds as
../group-writeback/check.py. Mutated probes may warn.

Test results: 395/395 at each of opt 0 and 3. All eight mutations
detected. The 390 successful grouped account fixtures contain 1,610
positions across flat and tree stores. The oracle reuses the previous
snapshot answers, derives margin from the fixture product and divisor
or adjustment and supplies the fixture's zero entry and funding words.
Five additional probes separate present zero from null, exercise the
byte branch with upper bits, maximum unsigned widths, all control
characters, quotes, backslashes and UTF-8. The initial harness imported
the ELF reader before capturing the previous transcript, failing its
prefix check. Capturing that import with the replay restored the check.

No byte registration, masks, gate, runtime parity or complete request
claim. Finite amounts and pre-resolved snapshot helpers only. Next
trace constructor inputs for tag-zero grouped rows without injected
account words.
