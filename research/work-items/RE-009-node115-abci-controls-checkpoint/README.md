# RE-009 · #3923 · Named Locus counters

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3ec973d625a1aced38545d4d46000651ed099323` with the
[typed checkpoint](../RE-009-node115-abci-typed-checkpoint/) overlay.
All instruction and data addresses below are ELF virtual addresses.
[Operands](operands.tsv) include file offsets, exact FDE ranges for code
sites, raw bytes and the direct call targets checked against the ELF.

The [Rust module](../../../src/node115-abci/src/state/named_checkpoint_typed/controls.rs)
adds owned values for two formerly opaque Locus children. The earlier
[layout sketch](../RE-008-fam-a-order-decoders/state/l/src/locus.rs)
gave the size of the `uac` record. The reader and writer pairs below
establish the nested representation and the two bucket clocks.

## Observations

| Locus index and key | Reader call → helper | Compact call and source | Expanded call and source | Named helper |
| --- | --- | --- | --- | --- |
| 10 `ctr` | `0x332d25d → 0x32a1740` | `0x5480c92 +0xa78` | `0x5481c42 +0x15e8` | `0x5679120` |
| 11 `uac` | `0x332caaf → 0x3292600` | `0x5480cb1 +0x9b0` | `0x5481c61 +0x1520` | `0x5678c70` |

Both arms write to the same scratch at `rsp+0xc70` in `0x332c430`. The
[replayer](verify.py) checks the first 256 and 72 bytes respectively
against the separate stores in that visitor. The `ctr` tail copy at
`0x332d301` moves 208 bytes from `+0xca0` to `+0x4220`. The first 48
bytes are split across stack locations. The `uac` header is at `+0x4d8`.
[Paired runs](paired.tsv) supply both children in one Locus input, in
both orders, with each spelling. Both writers reproduce the same two
adjacent named fields from those stores in 8/8 runs. In 8/8 duplicate
outer-key controls the second value is still unread when the arm fails.

* `ctr` emits `tn vn tc sc to so ac ad`. Six words start at `+0xc8`,
  `ac` occupies the first 200 bytes and `ad` is at `+0xf8`. The helper
  at `0x4e44e10` suppresses a default `ac`.
* The `ctr.ac` map call at `0x32a21b6` and the `uac` pair call at
  `0x314b3d0` both target `0x333eef0`. Both writers reach `0x4d95850`.
  This record emits `p m l L M b c s t`. The first four values are words
  at `+0x30..+0x50`. The next three are five-word records at `+0x50`,
  `+0x78` and `+0xa0`, each written by `0x4e0bb40` as `t s c u l`.
  Uppercase `M` differs from integer `m`. Both `l` and `L` are integers.
* The `s` and `t` buckets at `+0` and `+0x18` each contain a count and
  a clock. The clock is a packed date, seconds and nanoseconds at bucket
  offsets 8, 12 and 16. Each count of zero and each clock equal to
  `1970-01-01T00:00:00` is suppressed. A one-nanosecond difference alone
  makes the clock, bucket and parent record visible. Missing count fields
  in the other records also default to zero and disappear on write.
* `uac` is an ordered array of user/value pairs. The array reader
  `0x4707bf0` rejects duplicate users, including two spellings of the same
  user. `0x52d4c90` walks dense rows at stride `0xe8`, taking each user
  at `+0xd0` and value at `+0`. The user emits lowercase `0x` text. A
  default record still occupies a pair with an empty map. The exercised
  16-row case stays in descending order and uses array16.

## Comparison

[Replay rows](replay.tsv) give each original input, the exact output of
both writers and a refused input. The four value files total 657 bytes.
The populated cases use distinct offsets, a leap second and a three-row
table. The alternate cases exercise omitted defaults, integer width,
case-sensitive keys and a one-nanosecond clock.

| Additional [controls](boundaries.tsv) | Already canonical | Rewritten | Rejected |
| --- | ---: | ---: | ---: |
| `ctr` | 34 | 9 | 40 |
| `uac` | 1 | 27 | 36 |

Including the four fixtures, the two writers agreed for all 75 accepted
inputs. All 75 outputs were read again with identical live counter words
and ordered users. All 80 rejected controls stopped on the reader's error
path. The tests isolate every one of the 30 `ctr` leaves and 23 per-user
leaves, including maximum unsigned values, negative integers, invalid
dates and exact epoch boundaries. The Rust tests require full consumption
and byte equality on the named spelling, reject the 40 rewritten inputs
and 80 refused inputs, and test every proper fixture prefix plus trailing
bytes, mutations, duplicate users and an out-of-range clock.

No wire bytes are masked. [Live words](material.tsv) are a separate
little-endian comparison against the decoded Rust fields. Each bucket
contributes bytes 0 through 19 and excludes its four padding bytes. All
remaining record words are included, for 248 bytes per `ctr` and 192 per
`uac` value. Each `uac` row is prefixed with its 20 user bytes. Pointers,
table metadata and the remaining row bytes are outside this comparison.

## Method and limits

The replay uses the authenticated image and the typed packet's map
harness, entering `0x2fd7260` and stopping at `0x332de6e` before the
Locus required-field checks. It supplies initialized thread state to the
array and bin paths and binds the ELF `memcpy` import at `0x64df508` to
the existing copy model before the register call at `0x314b43f`. It uses
the same allocator, comparison and error-construction models as the
[earlier harness](../RE-012-i11358-state-file-small-records/). Error
bytes in the table describe this stop, without a full error ABI claim.
The compact and expanded writers run from `0x5480950` and `0x5481900`.
Only the selected child calls and the empty auxiliary list are real in
the interpreted frames. Unrelated children use the core sentinels.
Regrouping the reader stores as inputs to those writers is an inference
tested by re-reading their outputs.

The codec admits the named writer form. The target accepts other forms,
including positional records and nonminimal integers. No claim covers
every permissive input, an authenticated checkpoint, startup rewrites,
a complete root, a block transition or a compiled-code comparison.
No acceptance gate or byte registry changes. The next question is how
the raw visitors reduce these decoded values before startup rewrites.

## Reproduce

Run from the repository root. [Offline log](offline.log) records Linux
versions, source and lock hashes, and test output. The isolated test
crate used the typed core, these two Locus fields and the two matching
supplemental fixture substitutions. Its lock includes the existing path
dependency `node115-db/vendor/shlex-1.3.0`, missing from the base ABCI
lock. The five dependency warnings are from that vendored crate.
The captured image is only read as data. Use `--write` to regenerate
the value files and tables.

```sh
p=research/work-items/RE-009-node115-abci-controls-checkpoint
python3 -B "$p/verify.py"
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
cargo +1.95.0 test --quiet --locked --offline --manifest-path src/node115-abci/Cargo.toml \
  --lib state::named_checkpoint_typed::controls::tests -- --show-output
cargo +1.95.0 test --quiet --locked --offline --manifest-path src/node115-abci/Cargo.toml \
  --test named_checkpoint_typed -- --show-output
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
