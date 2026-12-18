# RE-004 #3913 · What does a FeeTracker referrer_states entry write?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe developed against 6c7e8e3fb00b9818e28b42c5205dcdcd2ad1e792.
Static analysis with two complete relocation-qualified Rust functions.
No gate change.

## Evidence

Addresses are ELF VAs with exclusive ends. In 0x56795d0 the load at
0x56799f3 names referrer_states at 0x9290f0. The +0xf8 argument at
0x5679a11 reaches 0x4da9070 at 0x5679a1e. The call at 0x4da913d
continues to 0x5279c20. The direct E8 scan with instruction decoding
found only this last parent for both writers. Indirect and tail users
remain possible.

| Site | Row FDE | Inferred writer | Raw equal | Placed |
|---|---|---|---:|---:|
| 0x527a16f | 0x51989b0..0x5198f6c | owned Vec | 1389/1468 | 1468/1468 |
| 0x527a27c | 0x51981a0..0x5198568 | borrowed Vec | 884/968 | 968/968 |

The borrowed writer tests serializer byte +11 at 0x5198218 to choose
a map or array header. Owned uses +27. Both count non-default fields
and serialize in the order below. Owned embeds key bytes. Borrowed
uses five PC-relative key references and calls 0x57cf860. The Rust
types are inferences from the indicated operations and the two builds.

| Key | Key VA | Record offset | Observations and model |
|---|---|---:|---|
| c | 0x91e532 | 0 | +16 length, +8 pointer to string bytes, empty omitted |
| n | 0x91e53f | 56 | nonzero u64 to 0x57d00b0 |
| s | 0x91e54b | 24 | twice compared with empty via 0x4e07ec0, then sequence |
| b | 0x91e545 | 64 | nonzero u64 to 0x57d00b0 |
| n_per_bucket | 0x91e697 | 72 | nonzero u64 to 0x57d00b0 |

The s model pairs a 20-byte address with the 12-byte Timed record from
[referral-time](../RE-004-fees-referral-time/). At 0x5198452 the borrowed
writer calls 0x52bba60. The iterator advances 32 bytes at 0x52bbc24,
selects +20 at 0x52bbc30 and reaches 0x531fe80 and 0x5197c10. At
0x531ff6b the key writer passes capacity 42, length 20 and flag zero
to GOT slot 0x64e4d08 (RELATIVE to 0x2eabb50), then calls 0x57cf860.
The formatter stores 0x7830 at 0x2eabb62, tests the high nibble and
flag at 0x2eabb84, and indexes lowercase digits at 0x455d40. This
supports a 0x prefix with leading zeros preserved. The owned sequence
reaches 0x5198040 through 0x52af7b0 and 0x531a550. The sequence
implementations themselves differ in this build.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5,
GNU nm and rustc 1.95.0 (LLVM 22.1.2). Only independent tests execute.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-referrer-row
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The MIT probe reuses RE-001-i3914-l1-map-eq-and-cmp-wave2 for L1Map,
the locked RE-004-node115-token-info-writers harness for dependencies
and the RE-004-fees-user-row ELF comparison and unwind checks. build.sh
records flags and the two target directories. ThinLTO, 16 CGUs, -O,
overflow checks, jemalloc, inline threshold 200, cold threshold 120
and unswitch threshold 150 are probe choices. Regenerate census.json
and bodies.bin with `python3 "$p/census.py" --write`.

## Implementation and comparison

The builds agree on full post-LTO STT_FUNC bytes, relocations and
unwind records. Zero raw-equal functions, 2273/2436 raw-equal bytes.
Each writer has 24 four-byte PC32, PLT32 or GOTPCREL operands with
addend -4. census.json records original target bytes, both hashes,
object fields, symbols and bindings. bodies.bin retains unlinked bytes.
The replay checks data and direct destinations, the cleanup GOT and
_Unwind_Resume PLT slot, places S - P - 4 and compares every byte.
The CIE personality reference, FDE CIE, initial PC and exception table
references are resolved separately. Remaining CIE and CFI bytes and
52-byte LSDAs at 0x392f18 and 0x392eb0 agree.

All 19488 single-bit mutations fail placed equality. Changing the
last key to n_per_buckeT changes one immediate at owned +0x3b4 and
leaves the borrowed code identical. The data check rejects the latter.
Rust tests exercise all 32 subsets with both map representations and
named and positional writers, including a 32-byte string, epoch,
leading zero nibble, 127, 128 and u64::MAX. These are model checks.

## Results and limitations

No credit for 0x2767640, 0x3c1f7c0, 0x2766e30 or 0x3c1fd80. All
have differing direct destinations. Four supporting functions match
outside object fields. Their secondary bindings remain observations.
Map equality, sequence, integer, string and borrowed header helpers
differ in size. No vtable reference identified in the two bodies.
Original types, field meanings, runtime and personality implementation,
whole-image placement and component denominator remain open.

The pretty JSON candidate from the same build measures 1057 bytes
against 1073 at 0x5198570 (caller 0x5043e8d). The full negative is
retained separately without masks or credit. Next resolve the compound
tag carried in CL after the second empty-map test at 0x51986f6.
