# RE-009 · #3923 · Named staking checkpoints

Which values of Exchange slots 9 and 10 can independent Rust read and
write byte for byte after the Linux x86-64 #115 reader materializes them?
The target is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet concerns the `abci` checkpoint boundary. It uses synthetic
values and offline interpretation of the ELF. No captured program ran.

## Reproduce

The [offline log](offline.log) records a private Linux x86-64 build based
on `3ec973d625a1aced38545d4d46000651ed099323`, with the existing
`node115-abci` lockfile from `60e0874f09befc07135b476e47b696c35a0a262e`
including the vendored shlex dependency, the [typed checkpoint
core](../RE-009-node115-abci-typed-checkpoint/README.md), and both
fields registered. The log identifies the inputs by digest and shows
the shlex warning summary and test outcomes. Python 3.12.3, Rust 1.95.0
and Cargo 1.95.0 were used. Run from the repository root.

```sh
p=research/work-items/RE-009-node115-abci-stake-checkpoint
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
rustfmt +1.95.0 --edition 2024 --check src/node115-abci/src/state/named_checkpoint_typed/stake.rs
CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml --lib -j1 state::named_checkpoint_typed::stake::tests -- --test-threads=1
```

The default verification is read-only. Passing `--write` to
[verify.py](verify.py) regenerates the four values and the TSV evidence.
It uses the core packet's interpreter, the state-file readers and the
checkpoint-to-root slot records. All addresses below are unrebased ELF
virtual addresses. [operands.tsv](operands.tsv) includes file offsets.

## Observation

The jump table at `0x655820` in Exchange map visitor `0x2fd7260`
selects these arms. Both calls pass `rsp+0xb38` as scratch. The replay
checks the scratch bytes against the entire destination local at the map
loop exit before using that local and the reader's live heap for writing.

| Slot | Arm | Call → reader | Final local | Bytes | Compact call / source | Expanded call / source | Child writer |
| --- | --- | --- | --- | ---: | --- | --- | --- |
| 9 staking | `0x2fd8436` | `0x2fd8459 → 0x31cf310` | `+0x1e60` | 128 | `0x5480f2d / +0x3f08` | `0x5481edd / +0x4a78` | `0x5678250` |
| 10 c_staking | `0x2fd8dc5` | `0x2fd8de0 → 0x31db850` | `+0x4670` | 864 | `0x5480f4c / +0xd88` | `0x5481efc / +0x18f8` | `0x56751e0` |

The compact and expanded entry points `0x5480950` and `0x5481900`
use named options `00 04 00 01 00`. Each writer emits the selected child
through its actual call and a preallocated output buffer. The harness
supplies fixints for unrelated children, plus the key when necessary.
Only the selected value bytes between the verified key and call return
are retained. The reader handles a one-entry map, stopping at `0x2fda834`
before absent-field checks. The harness models allocation, libc operations,
selected error constructors, selected SIMD operations and thread-local
state as in the core packet. Inputs fit in the reader's 4 KiB segment.

The first pass takes positional records. The second reads the emitted
named values and writes them with both layouts again. All four values
were consumed completely and all four emissions per value agreed.
[replay.tsv](replay.tsv) provides input, emitted and refused bytes.
[calls.tsv](calls.tsv) records 6 and 26 named-member calls in order on
the populated re-read through `0x31cf310` and `0x2fb0a00`. The latter
is the map path of `0x31db850`.

| Value | Input bytes | Emitted bytes |
| --- | ---: | ---: |
| [Populated 9](populated-9.rmp) | 520 | 1180 |
| [Alternate 9](alternate-9.rmp) | 36 | 158 |
| [Populated 10](populated-10.rmp) | 1411 | 3460 |
| [Alternate 10](alternate-10.rmp) | 530 | 1711 |

* Slot 9 emits a six-field map. The validator identifiers are 32 bytes
  rendered as 64 lower-case digits after `0x`. Delegator, hot and cold
  accounts use 20 bytes. Zero is valid for epoch numbers and rejected
  for the duration. The two slot 10 tracker periods also reject zero.
* Slot 10 emits `de 00 1a`. Its validator and signer tables use 20-byte
  keys and proposals use 32-byte keys. The fixtures cover all four
  observed proposal categories and three vote choices. The maximum
  validator count and native reserve each emit explicit nil when absent.
  The user row omits zero `b` and absent `l`. A present epoch timestamp
  still emits `l`. The queue orders timestamps and preserves row order
  within a timestamp.
* In `jvt`, the observed quorum forms are `N` and a single `Q` member
  with nil payload. The single populated `vts` entry has a nil key and
  its `vks` maps addresses to times. Both `hsc` and `hvs` emit empty arrays.
  The tested nonempty versions fail. Both `gms` and `vms` reach
  `0x46f3cb0`. Negative zero and the smallest positive subnormal survive.

## Profile table

At `0x56753ce` the writer selects `+0xd0` for `validator_to_profile`.
The call at `0x56753db` reaches the 219-byte FDE
`0x4da9f80..0x4daa05b`. The ring arm scales three indices by `0x70`.
Its call at `0x4daa04d` reaches `0x52be510`. In the two-profile case
the verifier observes the key pointer in RDX at `0x52be7f5` and the
value pointer in RSI at `0x52be8ba` before delegating each instruction
to the same interpreter. The targets are `0x531fe80` and `0x51a94e0`.
[profiles.tsv](profiles.tsv) records both layouts. Relative to the
first row the two keys begin at 0 and 112, and the profiles at 24 and
136. The fee, IPv4 octets, signer and flag are at row offsets 72, 80,
84 and 104. Both writers emit the inserted profile. A duplicate
validator key fails in the reader. The alternate tree arm and wrapped
rings remain outside this witness.

## Implementation and limits

The [Rust codec](../../../src/node115-abci/src/state/named_checkpoint_typed/stake.rs)
replaces the core's two opaque values with owned records. Rust type
names and meanings of abbreviated fields are interpretations. Every
byte comparison uses the original named representation with no masks.
The five tests compare all 6,509 bytes, reject all 6,509 proper prefixes,
and exercise malformed and edited values. [controls.tsv](controls.tsv)
gives the exact substitutions and #115 results for 29 controls. Six
changes survive both writers, 18 fail, four normalize to the original,
and one leaves a trailing byte. Each of the four replay rows also checks
a wrong outer marker. Strict admission rejects normalization or a suffix.
A caller can edit the epoch, profile table, profile name or jail quorum
and reproduce the corresponding interpreted output.

Support is limited to named writer forms, including the observed
four-octet `Ip` and empty `hsc` and `hvs`. Other forms fail closed.
Alternate input spellings, omitted members accepted by other readers,
unbounded table shapes, error text and complete state validity are open.
There is no compiled-body comparison, transitive call, relocation or
vtable closure, two-build identity result, authenticated checkpoint,
chain-transition proof or acceptance gate here. Next compare the raw
root visitor streams produced from the same materialized fields.
