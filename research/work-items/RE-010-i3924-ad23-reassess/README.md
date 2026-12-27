# RE-010 #3924 · Action 64 reassess_fees

Three complete Linux x86-64 node #115 dispatch handlers match after resolving
the compiler's 115 relocation operands to the indicated target destinations.
The acceptance input is SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This independent MIT Rust probe was built from repository base
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. Only the emitted `driver`
function in each configuration is registered. The captured ELF is read as data.

## Entry and extent

The action entry inventory in `../RE-010-node115-action-entry-inventory/entries.tsv`
ties each wrapper to action index 64. The verifier rechecks each wrapper's FDE,
unique call, prior-time address loaded into RSI, state register moved to RDI
and subsequent AL = 14. Both prior-time constants decode as
`(0xf6401a, 0, 0)` in the probe's signed day, seconds, nanos projection.
All address ranges exclude the end.

| Copy | Wrapper | Call | Prior time | Handler FDE | Instructions |
| --- | --- | --- | --- | --- | ---: |
| Central | 0x2c116b0 | 0x2c11a98 | 0x5ff7b8 | 0x2bed270..0x2bedca2 | 572 |
| Timed | 0x5528ee0 | 0x5529620 | 0x924f14 | 0x54c7b10..0x54c870b | 650 |
| Recording | 0x552f1f0 | 0x552f930 | 0x924f14 | 0x54c6f10..0x54c7b0b | 650 |

| Copy | Raw equal | Outside RELA | Fields | Placed equal | LSDA entries |
| --- | ---: | ---: | ---: | ---: | ---: |
| Central | 2481/2610 | 2478/2478 | 33 | 2610/2610 | 6 |
| Timed | 2919/3067 | 2903/2903 | 41 | 3067/3067 | 9 |
| Recording | 2919/3067 | 2903/2903 | 41 | 3067/3067 | 9 |
| Total | 8319/8744 | 8284/8284 | 115 | 8744/8744 | 24 |

## Reconstructed behavior

The field names and meanings below are inferred. `probe.rs` asserts the
projected layouts used in the three bodies. It uses the repository's
`src/node115-base/src/l1_map.rs` and the locked hashbrown 0.15.2 implementation.

* When the primary marker at state +0x80 equals one, the handler looks up
  its token in the map at +0x590 before checking the clock. Mode 2 skips
  equal minutes of the day even across dates. Other modes skip when the
  signed prior day is at least the current day.
* The primary and market volume calls receive the current day and 14.
  The primary result can be doubled. Market rows have stride 0x510 and
  ID at +0x50. Mode 2 includes IDs 0, 18, 44, 53, 55, 58, 59, 60, 108
  and 109. Volume and credit addition report overflow before saturating
  if the reporter returns.
* Central groups rows in one call to 0x2d55bf0. Timed and recording call
  0x5b33d50 and 0x5b33240 respectively, followed by 0x4dbfd70. Recording
  moves the projected state fields from markets onward by +0xb70.
* Each group owns a vector of 152-byte updates. Tag 3 ends that batch.
  The other tags resolve a 20-byte address at +128 and replace the user's
  120-byte rates payload from +8. Tag 2 stops there. Tags 0 and 1 set
  the day from +4 and clear word 5 of the key-zero token row. Tag 1 adds
  that word to word 1. Tag 0 accumulates it for final credit to key zero
  in the map at state +0x5b0, only when the aggregate is nonzero.
* Central uses separate hash, table lookup and default-entry calls at
  0x2b6e540, 0x26fe590 and 0x26f6360. Both upper copies hash at 0x4ef4560,
  search inline and call 0x4ef4ce0 on a vacant entry. The view of these
  buckets has stride 256, value size 224, hash at +224 and key at +232.

## Comparison and limits

`rebuilt.hex` concatenates the compiler's unmodified STT_FUNC bodies.
`records.json` retains the input hashes, target bytes, raw differences,
RELA records, target operand and location tables, unwind data, wrapper
paths and the complete negative compiler outputs. The companion shard
is `../../byte-windows/action-dispatch-ad23-reassess.json`.

Capstone must consume each entire FDE. Every branch must land on a decoded
local instruction. Direct calls and RIP-relative operands must agree with
`plan()` in `verify.py`. Each compiler field has width four, addend −4 and
type R_X86_64_PLT32, R_X86_64_GOTPCREL or R_X86_64_PC32. Only those fields
are excluded from the middle comparison. The final comparison resolves
them as destination + addend − field address and compares every byte.
The verifier checks symbol consistency, direct call boundaries, GOT
referents and the _Unwind_Resume PLT symbol. It compares CIE parameters,
active CFA instructions, raw LSDA and decoded cleanup sites. Only the
central compiler CFA has four extra trailing DW_CFA_nop bytes.

Placement depends on the stated binding plan. The target overflow
locations 0x6493948 and 0x6487460 name `l1/src/qtys/impl_ntl.rs` line 682
and `l1/src/qtys/mod.rs` line 835 respectively, both column 1. These and
the indexmap bounds locations correspond by role in the probe, with
different compiler paths and coordinates. Hashbrown locations agree by
source suffix, line and column. External function declarations model
call boundaries, including a non-unwinding hash call and sized jemalloc
release. The selector internals, opaque state, original source types,
callee bodies, full data sections and complete link remain outside this
comparison. The packet establishes no whole-node or component gate.

## Offline reproduction

Run from a full checkout with the pinned artifact and vendored dependencies.
Linux x86-64, Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2) were used.

```sh
p=research/work-items/RE-010-i3924-ad23-reassess
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
```

The first Python command replays the recorded evidence. The second checks
two independent clean builds of each positive and negative configuration
against the packet and runs the reconstructed Rust tests. Only `--write`
regenerates the records, source hex and shard. `offline.log` records a fresh
rebuild. The exact compiler argument vectors are in `build()`. Cargo builds
`-p indexmap` offline, locked, release, one job using the manifest in
`../RE-010-node115-address-row-entry/probe`. The object probes use
`--edition=2024 --target x86_64-unknown-linux-gnu --crate-name trial
--crate-type=bin -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=3
--emit=obj`. Timed enables `upper` and recording enables `upper` and
`recording`. Companion references retain unspecialized calls. The upper
map ownership round trip also affects compiler scalar replacement.

The only executables run for behavioral testing are the reconstructed
`--test` binaries. Seven tests per configuration include the shared map
tests, signed date and minute gates, optional lookup, filtered markets,
overflow reporting and collision-heavy settlements. Each configuration
exercises the 56 well-formed cases from
`../RE-004-i3913-daily-ledger-settlement/cases.tsv`. The two malformed
tag fixtures 4 and 5 cannot be represented as valid `Option<Option<bool>>`.
Prior credit is injected through an earlier distinct user.

Moving the central day load past the tag check preserves length but changes
27 bytes outside RELA. Dropping the companion table constructor increases
both upper bodies to 3068 bytes. Controls also reject 69,952 single-bit
target changes, five malformed relocation edits per copy, and two unwind
edits per copy. Shifting each referenced destination by one still passes
the masked comparison and fails the final placement check.

## Integrated replay

[Linux rebuild](linux-3ec.log) on `3ec973d625a1aced38545d4d46000651ed099323`.
The integration revision adds two methods to `src/node115-base/src/l1_map.rs`.
The fresh build records that dependency hash. The compiler-generated symbol names changed. Their complete current
spellings are retained in the comparison. The compiled bytes, relocation
offsets, kinds, addends and comparison results are unchanged. The original
offline log records the earlier build.
