# RE-009 · #3923 · Named checkpoint for Exchange slot 1

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The isolated Linux test used `3ec973d625a1aced38545d4d46000651ed099323`
with the typed checkpoint core, books codec and slot 1 additions. The
[compiler log](compiler.log) records source, fixture verifier and lockfile
digests. All addresses below are ELF virtual addresses.

Can a named checkpoint regenerate `perp_dexs` from owned values, including
populated books, funding, TWAP and annotations? Previously the typed
envelope retained this slot as a slice. The new
[Rust field](../../../src/node115-abci/src/state/named_checkpoint_typed/perp.rs)
round-trips the six examples below and never stores their MessagePack bytes.

## Reproduce offline

Run from the repository root with Python 3.12 and Rust 1.95.0.

```sh
p=research/work-items/RE-009-node115-abci-perp-checkpoint
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
rustfmt +1.95.0 --edition 2024 --check src/node115-abci/src/state/named_checkpoint_typed/perp.rs
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --lib named_checkpoint_typed::perp:: -- --test-threads=1
```

The original base lock omits the vendored `shlex` dependency of
`node115-db`. The private build used an offline refreshed lock with
`shlex` 1.3.0. No manifest or dependency change belongs to this field.
The [offline log](offline.log) records the interpreter results. The
[compiler log](compiler.log) records seven passing tests and five warnings in that dependency.
The packet has no build-time dependency on a captured binary.
The verifier only reads the authenticated ELF. Running it with `--write`
regenerates the two field values and the TSV files.

## Reader and writer observations

[Operand records](sites.tsv) preserve the bytes, containing FDE ranges,
call sites and four field-key loads. The slot 1 displacement `19309802`
at `0x655824`, relative to `0x655820`, selects `0x2fd8839` in the map
visitor `0x2fd7260`. Its call at `0x2fd8868` reaches `0x2f43040`.
Success tag 9 is at frame +0xb38. The payload starts at +0xb40, and
the arm copies 24 bytes to +0x200. The verifier compares both locations
and checks allocation size against capacity times 512 for nonempty
vectors. At `0x38a7f63` the vector reader shifts by nine bits and copies
0x200 bytes per row.

The named compact and expanded writers at `0x5480950` and `0x5481900`
take the vector at +0x3ac0 and +0x4630 respectively. Both call
`0x52fa060`. Its loop calls `0x535ef10` at `0x52fa189`. For both
layouts the verifier observes the exact receiver pointer on every
nested child call, including the conditional fourth call.

| Row child | Offset | Positional reader | Named writer |
| --- | ---: | --- | --- |
| books | 0 | `0x2f4f410` | `0x52f6b40` |
| funding_tracker | 0x18 | `0x3231af0` | `0x5b00700` |
| twap_tracker | 0x188 | `0x3135b00` | `0x5a0d240` |
| perp_to_annotation | 0x1e0 | `0x31539a0` | `0x4daa240` |

The instructions at `0x535ef31` use the final length at +0x1f8 to
choose a three- or four-member record. An empty annotation table is
omitted. Every funding record has nine fields. Premium and annotation
keys are sorted. The set `hl_only_perps` is sorted and deduplicated.
The override, multiplier, interest and clamp tables preserve insertion
order and reject duplicate keys. The annotation writer can omit each
of `l`, `c`, `d`, `n` and `k` independently. An epoch clock, empty
category, empty description, absent name or empty keyword list disappears.
A present empty name survives.

## Target comparison and controls

The [replayer](verify.py) reuses the [typed interpreter](../RE-009-node115-abci-typed-checkpoint/verify.py)
and its earlier one-entry Exchange reader. It stops at `0x2fda834`,
before the top-level required-field checks. It preloads the existing
`memcpy` model at GOT slot `0x64df508` because the vector reader first
loads it into r12. Its four additional sets of FS operands use the core
model of initialized thread state. Allocation, libc and formatting models
are inherited. Each writer gets the stored vector plus the reader's
reachable heap. All unrelated named fields use the core stand-ins.
Only the selected value is compared.

| Synthetic input | Input bytes | Named bytes | Distinguishing observations |
| --- | ---: | ---: | --- |
| [Populated](populated-1.rmp) | 1143 | 2371 | Two book halves, priority, client IDs, occupied and vacant orders, fixed and trailing triggers, all nine funding fields, running and waiting TWAP, sparse notes |
| [Alternate](alternate-1.rmp) | 170 | 845 | Two DEXes, full-width words, signaling NaN payload, repeated set member, empty name and UTF-8 |
| Empty | 1 | 1 | No DEXes |
| Minimal | 17 | 299 | One DEX, no annotations |
| Annotations | 1012 | 1089 | All 32 subsets of five annotation members |
| Ordered | 290 | 572 | Four insertion-ordered tables, signed infinity, NaN payloads, subnormal |

[Replay](replay.tsv) and [boundary](boundary.tsv) retain the raw
inputs and outputs. Each named output is read through the target arm
again. Both writers must produce the same bytes before and after this
second read. There are no comparison masks.

The shared book codec and generic TWAP codec are inferences tested
against separate slot 2 and 18 paths. The populated book agrees over all
756 bytes. [Nineteen paired probes](books.tsv) include signed nonzero
level keys down to the i64 minimum and unsigned nonzero last prices up
to the u64 maximum. Nil and zero last prices both fail. The nested TWAP
agrees over all 1,158 bytes. [Twenty-seven paired probes](twap.tsv)
compare status, remaining bytes and error tag on asset, size, price,
duration and other boundaries. These are tests of the named field
representation. They do not establish that the two markets obey the
same trading rules.

The [controls](controls.tsv) include 19 target refusals and seven
accepted inputs that the target canonicalizes. Rust rejects all 26 as
canonical values and checks the seven regenerated results. Unit tests
also check edits, duplicate writer input, trailing bytes, and every
proper prefix of the two main values.

## Limits

This covers named outputs reachable by the exercised field readers.
The strict codec rejects alternative spellings, unknown members and
unsupported nested book or TWAP shapes. It does not reproduce all
positional inputs, allocation failures, error text, live-market invariants
or whole-file restoration. No captured state, executable run, code
comparison, relocation closure, repeat-build identity or acceptance gate
is claimed. The next question is whether these owned values produce the
same ordered reduction streams as the slot 1 visitor after restore.
