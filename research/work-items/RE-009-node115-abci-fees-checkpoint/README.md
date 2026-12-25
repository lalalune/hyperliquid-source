# RE-009 · #3923 · Fees and the Bole pool in named ABCI checkpoints

Which named values do Locus children 3 (`ftr`) and 8 (`blp`) produce after
the node reads them? This covers component `abci` on Linux x86-64 node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source base is `3ec973d625a1aced38545d4d46000651ed099323`. The two
fields were opaque in the [typed checkpoint core](../RE-009-node115-abci-typed-checkpoint/).
[Independent Rust](../../../src/node115-abci/src/state/named_checkpoint_typed/fees.rs)
now reads and regenerates them as owned values.

## Observations

[Replay](verify.py) authenticates the ELF and checks each map arm, reader
call, copy, key literal, writer source and delegated call. Addresses are
ELF virtual addresses. The [raw operands](operands.tsv) also give file
offsets. The one-entry Exchange reader calls Locus at `0x2fd78dc`.
Within `0x332c430`, the map jump table at `0x73da1c` selects these arms.
Each passes a result at `rsp+0xc70` in RDI, R15 in RSI and zero in EDX.

| Field | Arm | Call → reader FDE | Copied to | Size |
| --- | --- | --- | --- | ---: |
| 3 ftr | 0x332cf72 | 0x332cf8d → 0x3393070..0x3396772 | rsp+0x1ae0 | 400 |
| 8 blp | 0x332d33a | 0x332d355 → 0x3309630..0x330d74e | rsp+0x1840 | 336 |

The first 40 bytes move separately, including the final 16 at
`0x332c703`. The calls at `0x332d006` and `0x332d3cc` copy 360 and 296
bytes from `rsp+0xc98`. Every successful replay checks the complete stored
value against the scratch bytes at `0x332de6e`, before the required-field
checks. The replay keeps each reader's live allocations at their original
synthetic addresses and supplies the stored value to both named writers.

| Field | Compact 0x5480950, call and offset | Expanded 0x5481900, call and offset | Shared writer FDE |
| --- | --- | --- | --- |
| ftr | 0x5480b7a, +0x7d8 | 0x5481b2a, +0x1348 | 0x56795d0..0x5679b8a |
| blp | 0x5480c48, +0x670 | 0x5481bf8, +0x670 | 0x5674790..0x5674eee |

Both helpers emit their own three-byte key. The two outputs matched on
the entire selected child for each [row](replay.tsv). The replay reads
each emitted value again and runs both writers again. All four rereads
consumed every byte and regenerated identical named bytes. Only the
child values are retained. Other children receive the core's synthetic
stand-ins, except for its real empty `aux` trailer.

| Input | Positional bytes | Named bytes | Named value |
| --- | ---: | ---: | --- |
| Populated ftr | 617 | 1,764 | [value](populated-locus-3.rmp) |
| Alternate ftr | 220 | 611 | [value](alternate-locus-3.rmp) |
| Populated blp | 260 | 522 | [value](populated-locus-8.rmp) |
| Alternate blp | 171 | 241 | [value](alternate-locus-8.rmp) |

### Wire behavior

* The ten `ftr` members include an eight-member schedule, four binary64
  rates, VIP, maker and stake tiers, referral state and both fee totals.
  The signed total includes i64::MIN in the populated fixture. The spot
  total reaches u64::MAX. User rows retain the order 7, 4 while the
  address set and nested token maps sort ascending. User keys become
  lowercase 0x text. The sparse fee row at `0x549a430` and its trial at
  `0x54981f0` omit both signs of zero for scalar fields and all-zero rate
  arrays. A retained array preserves negative zero and a quiet NaN payload.
  Days include a leap day and signed years −1 and +10000.
* The `blp` writer emits a map16 with 22 members. Its reserve group writes
  a true flag as `u` and omits false, then writes integer `p` and token
  table `t`. The reserve's `M` and `m` require positive values when present.
  The `v` field is always present in both fixtures, with 0 distinct from
  nil. Each reserve and user token has exactly two legs. Within `b.er`,
  backstop keys retain the order 9, 2 and the second entry preserves
  `c = 0`. User rows order the counter `o` before `t`, suppressing a
  default counter. These observations supersede the provisional reserve
  spellings and user-row order in the [older type sketches](../RE-008-fam-a-order-decoders/state/l/src/).
* Additional context comes from the [fee field](../RE-004-fees-tracker-field/),
  [pool field](../RE-009-node115-abci-checkpoint-fields/) and compact
  [fee](../RE-009-i11359-compact-locus-ftr/) and [pool](../RE-009-i11359-compact-locus-blp/)
  studies. The correspondence between decoded memory and writer inputs
  is an inference tested by this replay. Economic units and private source
  type identities remain unresolved.

### Interpreter boundaries and controls

The [core interpreter](../RE-009-node115-abci-typed-checkpoint/verify.py)
models allocation, import calls and selected error constructors. The
original shared decoder stopped on FS operands in the two indexed tables,
a register-loaded memcpy in reserve decoding, the compare predicate at
`0x549a4c7` and a short pair's `pextrw` at `0x326e81f`. The extensions
are local to this script. They reuse the initialized 17-byte thread state,
supply the FS base at `0x3000c87`, resolve the verified memcpy slot
`0x64df508`, implement the two register-form `cmpneqsd` instructions
and extract the indicated word on the short pair path. No target bytes
are changed. The reader stops on a returned error or on the Locus map
loop exit. The result byte in [controls](controls.tsv) is the harness's
outer result, with no claim about the inner error text.

The target refused a boolean in place of each record. Of 31 additional
substitutions, 19 were refused, three normalized to the original
canonical bytes, and nine produced the same bytes as their altered
input. The controls cover duplicate keys, signed overflow, zero periods
and prices, short pairs, malformed days, negative duration, reordered
members and integer widths. The Rust tests replay all 31 and check every
proper prefix of the four values, a total of 3,138 truncations. They also
exercise edits to owned records. The strict named codec rejects a
reordered record immediately. The enclosing canonical byte check catches
integer encodings that the reader accepts but the writer shortens.

## Reproduce

Use Linux x86-64, Python 3.12.3 and Rust 1.95.0 with the repository's
offline dependencies. The private build included the typed core, Locus
registration for indices 3 and 8, and the upstream ABCI lockfile from
`e640d27065b6e198c0e5ab925b3a8ab660f7132f` for vendored shlex. No manifest
changed. Run from the repository root.

```sh
p=research/work-items/RE-009-node115-abci-fees-checkpoint
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
rustfmt +1.95.0 --edition 2024 --check src/node115-abci/src/state/named_checkpoint_typed/fees.rs
CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=1 cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --offline --locked --lib state::named_checkpoint_typed::fees:: -- --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline replay](offline.log) reproduced all seven data files on a
second run. Pass `--write` to regenerate them. The [Rust log](rust.log)
records four passing tests, compiler and lockfile identities and the
existing shlex warnings. No captured executable ran and no chain fixture
was used. These results concern canonical named values. General input
aliases, arbitrary collection sizes, a complete state restore, raw root
reduction and a subsequent block remain outside this comparison. There
is no compiler-window comparison, normalization mask, whole-ELF claim or
gate request. The next question is how the two decoded children feed
their raw reduction visitors before startup changes.
