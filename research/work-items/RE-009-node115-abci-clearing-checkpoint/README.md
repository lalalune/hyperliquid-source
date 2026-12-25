# RE-009 · #3923 · Named clearinghouses at Locus index 1

Which values of `cls` can component `abci` read as owned fields and write
back exactly? This packet targets Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [Rust module](../../../src/node115-abci/src/state/named_checkpoint_typed/clearing/)
models all 19 members of each row, including both observed `moh` variants.
The comparison covers named MessagePack for this child only.

## Reproduce

Use the repository root and a locally provisioned target ELF. This run
used base `3ec973d625a1aced38545d4d46000651ed099323`, the
[typed core](../RE-009-node115-abci-typed-checkpoint/) and the ABCI
lockfile from `e640d27065b6e198c0e5ab925b3a8ab660f7132f` for the
existing vendored shlex dependency. No crate or manifest was added.
The [offline log](offline.log) records versions, hashes, tests and warning
summaries from a single-job private build on Linux.

```sh
E=research/work-items/RE-009-node115-abci-clearing-checkpoint
S=src/node115-abci/src/state/named_checkpoint_typed
(cd "$E" && sha256sum -c MANIFEST.sha256)
python3 -Bu "$E/verify.py"
rustfmt +1.95.0 --edition 2024 --check "$S/clearing/mod.rs"
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_TEST_DEBUG=0 RUST_TEST_THREADS=1
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml \
    --lib named_checkpoint_typed::clearing:: -- --test-threads=1
```

[verify.py](verify.py) compares all six generated files byte for byte.
Its optional `--write` flag overwrites those files. It imports the typed
core's field harness and the repository's x86 interpreter. The target is
parsed as data. No node or visor was run. All [inputs](samples.py) are
synthetic, including repeated-byte users.

## Observations from the ELF and replay

[operands.tsv](operands.tsv) gives virtual addresses, ELF file offsets and
raw bytes. The verifier checks the direct call edges and callee FDE starts.
It also checks the source operands for each writer layout and all 19 row
fields. The visitor uses these calls.

| Call VA | Target | Result used here |
| --- | --- | --- |
| `0x2fd78dc` | `0x332c430` | Exchange selects Locus |
| `0x332d134` | `0x2f4d3e0` | Locus selects `cls` with type name `Clearinghouses` at `0x7d23bf` |
| `0x2f4d668` | `0x3899fe0` | Read vector |
| `0x389a09e` | `0x3274e70` | Read one `0x510`-byte row |
| `0x5480b17` | `0x52f8530` | Compact writer at `0x5480950`, source `+0x7c0` |
| `0x5481ac7` | `0x52f8530` | Expanded writer at `0x5481900`, source `+0x1330` |
| `0x52f8659` | `0x5aec940` | Emit the 19-member row map |

At the successful Locus stop `0x332de6e`, tag 9 at `rsp+0xc70`
accompanies a 24-byte vector at `rsp+0xc78`. The copy at `rsp+0x1d8`
must match. The reader consumes each positive input fully. The verifier
checks capacity, backing allocation and the actual number of row calls.
It supplies the copied material and reader heap to each writer using the
[layout evidence](../RE-009-node115-checkpoint-to-root-slots/). Both
writers must visit every row pointer in stride order and each selected
field call in order. For instance `0x5aece22` loads the binary64 scale
at row `+0x4e0`. In `0x5b6b930`, the calls at `0x5b6b995` and
`0x5b6b9aa` emit that floating value followed by integer zero. Both the
nonzero input token and the changed token in the controls yield zero.

The one-entry visitor stops before other required Locus fields are checked.
For refused inputs the outer Exchange arm sees the returned error. The
verifier requires result tag 2 and records the error tag and unread count.
The harness models libc copies, allocator operations, selected error
constructors and initialized thread-local state. This extension supplies
the thread pointer at `0x3000c87`, uses the core's 16 fixed bytes and
initialized flag at FS offset `-0x450` and resolves the cached `memcpy`
import at `0x64df508` before the load at `0x389a04c`. It changes only
the in-process interpreter. Named options are `00 04 00 01 00`. Unrelated
field calls use the core's synthetic stand-ins, which are excluded from
the extracted value bytes. The synthetic reader accessor starts at input
`+0x1000`, so this replay rejects inputs within 16 bytes of that bound.

## Typed comparison

[replay.tsv](replay.tsv) contains input, emitted and refused hex for the
two primary cases. Both layouts agree exactly. Reading each emitted value
and passing the material through both writers again reproduces the same
bytes. No normalization masks apply.

| Named child | Input bytes | Output bytes | Important paths |
| --- | ---: | ---: | --- |
| [Populated](locus-populated-1.rmp) | 1,514 | 2,724 | Main, three margin modes, tiered tables, positions, user orders, reference prices, guards, signed deposits and dates |
| [Alternate](locus-alternate-1.rmp) | 939 | 1,986 | Hip3, delegated permissions, approvals, ordered deposits and fees, negative zero |

The nine [additional cases](additional.tsv) also compare both layouts
and read the output again. They include the empty vector, two different
two-row vectors, sparse positions, all 15 ordinary and eight nested star
actions in reverse input order, explicit and absent approvals, reference
key ordering, repeated tier bounds, signed-width boundaries, years outside
0000–9999, infinities and a NaN payload. The distinct map keys, EMA sample
counts and prices in `mixed-oracle` distinguish adjacent fields.

The [62 named mutations](controls.tsv) are single anchored substitutions
on the primary outputs. A dash denotes no bytes or no error. Of these,
50 return a target error, six rewrite to the original bytes and six
produce changed canonical output. Rewrites include wider markers, an
unsorted repeated set, a changed scale token and an explicit user default.
The two separate refused inputs are nil and a vector holding an empty row.

The independent reader uses Rust types for the supported shapes. Signed
integers retain the full i64 range and floating values retain their bits.
An ordered table keeps insertion order and rejects repeated keys. Sorted
maps and sets use their own ordering. In the duplicate-tier case the
target retains the last entry for a bound. The named reader requires
strictly increasing bounds. Missing sparse members reconstruct the tested
defaults, including cross leverage and table ID 20, epoch time and zero
balances. Present false and absent optional flags remain distinct.
These are inferences about stored values from the observed output.

The [five unit tests](../../../src/node115-abci/src/state/named_checkpoint_typed/clearing/tests.rs)
compare all 11 positive outputs, check all 62 mutations against strict
admission, reject each of 4,710 proper prefixes of the two primary values
and check trailing bytes and invalid typed edits. The log also records
a private integration run of the existing envelope tests with only this
new Locus replacement registered. Integration used the core's two base
envelopes and a typed assignment to `locus.cls`. The module tests above
can be reproduced independently of those other registrations.

## Limits

The strict decoder checks a complete value and equality with its canonical
encoding. It refuses unknown variants, unmodeled fields, positional
alternatives, noncanonical widths and explicit omitted defaults. Its
errors describe local admission. Exact target diagnostics and the full
space of accepted reader inputs remain open. The row layouts and bounds
above do not establish a native Rust ABI, arbitrary allocator behavior,
whole-file restore, startup rewrites or an application hash. No two-build
identity check, function-byte comparison, relocation or helper closure,
coverage count or progress gate is claimed. The next question is which
raw child streams the #115 reduction visitor emits from this same material
before startup.
