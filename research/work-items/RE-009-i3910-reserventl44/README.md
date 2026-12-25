# RE-009 #3910 · ReserveAccumulator.order_ntl

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Production base `c295616751a1ad74f1c2441cd8f9eb0902e19035`.
The component is ABCI on the Storage named checkpoint path.
All ELF checks here are static. The only runtime tests exercise independent
Rust code on synthetic inputs. No captured executable or interpreter was run.

## Finding and production change

The reserve reader passes the three-byte name **Ntl** twice. The existing
`state_vaults::Ntl` is the same unsigned domain wrapper used for a follower
basis. The old `state_trackers::ReserveAccumulator` declared its order amount
as `UsdcNtl`. The new integration test triggers Rust E0308 at the destructuring
and assignment sites against the old field. Existing tests continued to pass
because both wrappers read through `state_records::read_ntl` and store a u64.

* `src/node115-abci/src/state/state_trackers.rs` uses the existing Ntl in
  the public field and its map/sequence decoder declaration.
* `src/node115-abci/src/state/named_checkpoint_typed/wire.rs` includes Ntl
  in the unsigned encoder macro. Other UsdcNtl consumers retain their codec.
* `src/node115-abci/tests/reserve_ntl_115.rs` checks the concrete type,
  acceptance and error boundaries, no tracker replacement on failure, and
  exact unsigned encodings in the complete synthetic alternate checkpoint.

This changes the Rust type required by callers that construct or destructure
the public field. The wire contract and parser are preserved. Prior visitor
work in `RE-009-i3910-visitunit44` led to this question. The proof here
does not require its forecast, matched bodies or registered records.

## Observations from the target

The Exchange map reader 0x2fd7260 indexes 0x655820. Slot 36 reaches 0x2fd7d86
and the call at 0x2fd7dac to 0x3302c50. The paired row path reaches 0x3732520
then 0x3127230. In that reader, the second switch arm at +972 has a duplicate
branch to the nine-byte `order_ntl` label. The missing-field path uses the same
key. The sequence reader first decodes Spot, checks the length and then
dispatches the same newtype. All instruction offsets below are decimal.

| Caller | Name | Name loads | Payload calls | Destination |
|---|---|---|---|---|
| 0x3127230 reserve | Ntl, length 3 | +995, +4992 | +1002, +5015 | 0x2f48650 |
| 0x1c46fa0 vault ownership | Ntl, length 3 | +624, +4259 | +631, +4277 | 0x17d4770 |
| 0x31a1270 parent vault | UsdcNtl, length 7 | +576, +1995, +2110, +2159 | +583, +2002, +2128, +2177 | 0x2f59a60 |

The name arguments distinguish the caller types. The wrappers skip a special
length-10 name test for both observed lengths. The downstream scalar and
tuple paths also explain why a type mistake was invisible to coarse wire tests.

| FDE family | Bytes | Four-byte reference fields | Raw differing bytes from reserve to vault / parent vault |
|---|---:|---:|---:|
| Newtype | 2,511 | 38 | 137 / 110 |
| Bare scalar | 760 | 7 | 14 / 21 |
| Array visitor | 392 | 5 | 18 / 9 |

`observations.json` preserves each raw hash, all difference offsets and all
reference offsets. The fieldtypes43 comparison helper masks only four-byte
RIP-relative displacements and external direct call or jump immediates.
All other bytes match in each family. That is supporting shape evidence.
No normalized result is submitted as a code match.

### Values and refusals

* The bare scalar path reaches 0x33ef4f0 via 0x64e2740. Positive integers
  and zero fit the unsigned amount, including the full uint64 range. The
  negative fixint and signed marker paths share the custom error formatter
  0x41fb020. Its literal at 0x43d029 says `invalid value {} for NtlPriv when
  visiting i64`. The project outcome is `ScalarError::NtlNegative`.
* The array visitor 0x41fb860 rejects length zero. Its first element goes
  through the ordinary u64 reader at 0x348e980 via 0x64e2580. A negative
  payload there gives `InvalidValue(Signed(...))`. A second item is consumed
  through 0x31d5e50 and its own parse error is propagated. A remaining count
  after successful consumption gives tag 4 with the count consumed, hence
  `LengthMismatch(2)` for a three-item array with two valid first elements.
* The earlier tracker packet has 1,456 slot-36 observations, 374 accepted.
  The verifier selects 14 fixed-context operands that cover every amount
  case in the first two new tests. It also checks the common operands in
  two independently recorded contexts. All 35 parent-vault amounts and 14
  follower-basis amounts in each of map and sequence form agree on the
  amount or refusal code. The comparison uses the recorded diagnostics
  where available. The exact presentation of every Serde error and arbitrary
  depth limits remain outside this proof.
* The compact and expanded named writers 0x5480950 and 0x5481900 use offsets
  +0x4038 and +0x4ba8 respectively. Both call 0x5676f80 and reach 0x4daa150,
  0x52ca490 and 0x58de5a0. The last loads `order_ntl` at +191, emits the key
  at +206 and loads a qword from receiver +0x38 at +221. At +233 it calls
  0x57d00b0. This routine selects a positive fixint through 127, then 0xcc,
  0xcd, 0xce or 0xcf and the appropriate big-endian payload. The new test
  checks both sides of every transition and 0 and u64::MAX. The boundaries
  are derived from the code. The existing writer replay independently
  supplies the canonical alternate frame and the populated field.

The value fixtures come from `RE-012-i11358-state-file-trackers`,
`RE-012-i11358-state-file-small-records`,
`RE-010-node115-vault-withdrawal/follower-balances`,
`RE-009-node115-abci-typed-checkpoint` and
`RE-009-node115-abci-named-checkpoint`. They are pinned prior evidence.
No new target run is implied by replaying them in Rust.

## Provenance and verification

`forward.patch` contains only the two production edits. `source.py` requires
both new source hashes and the new test hash. It reverses each hunk in a
unique context, checks the original file hash, reapplies it and regenerates
the exact unified patch. The original tracker SHA-256 is
`47f3899f7d0b7024a90c99839c64d023c459306fbc6ede3ac3ecdc8bde0aa2d3`.
That is the input used by `RE-009-i3910-wavepeer43`. Consumers of that
historic source may use `previous(str(path), path.read_bytes())` from
`source.py`. The helper refuses any other current digest.

The [static log](static.log) reports 33 decoded FDEs, 92 checked edges,
eight resolved pointers and nine controls. These include a wrong reader
type, signedness, field offset and encoding tag, as well as a source change.
The [Linux log](native.log) includes the compiler versions, the 22 passing
baseline tests, both expected type errors and all 25 tests passing after
the change. Five pre-existing vendored shlex warnings remain. The Rust
library suite and the full node were outside the five integration targets.

From the repository root, use Python 3.12, Capstone 5.0.7, GNU patch and the
installed Linux x86-64 Rust 1.95.0 toolchain with rustfmt. The destination
for the replay must be new. The script builds in a private copy of the 318
hashed inputs listed in `BUILD.sha256`. It applies both patch directions in
that copy, verifies hashes and runs Cargo locked and offline with one job.

```sh
set -eu
p=research/work-items/RE-009-i3910-reserventl44
work=$(mktemp -d)
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/verify.py" > "$work/static.log"
cmp "$p/static.log" "$work/static.log"
bash "$p/replay.sh" "$work/build" > "$work/native.log" 2>&1
grep -E '^test result|^error\[E0308\]' "$work/native.log"
```

During integration `verify.py --source-root PATH` may read the three
proposed files from a private overlay. The remaining pinned inputs are read
from the repository root. No production write or registry update occurs
in the static verifier.
