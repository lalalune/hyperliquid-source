# RE-009 · #3923 · Exchange slot 8 in the named checkpoint

The `abci` question was whether the #115 Exchange visitor's `bridge2`
value can be owned and written back from typed data. The [new module](../../../src/node115-abci/src/state/named_checkpoint_typed/bridge.rs)
covers all 15 named members, including populated rows of all five trackers.
It retains no input slices. The [core checkpoint packet](../RE-009-node115-abci-typed-checkpoint/)
left this field as a one-byte stand-in. In the two integration fixtures the
replacement values have 1,953 and 497 bytes. The original envelopes are unchanged.

The target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference tree is `3ec973d625a1aced38545d4d46000651ed099323`.
The [offline log](offline.log) identifies the tested overlay of the typed
core, integration test, bridge module and dependency lock by SHA-256.
No external source or live checkpoint was used.

## Evidence

All addresses below are ELF virtual addresses. [verify.py](verify.py)
checks the file digest, reads actual FDE bounds and interprets the file as
data through the core packet and `tools/x86_115.py`.

* Entry 8 of the signed jump table at `0x655820` is `69 36 98 02`,
  selecting `0x2fd8e89` in Exchange map visitor `0x2fd7260`.
  The instruction at `0x2fd8e97` sets the output pointer to `rsp+0xb38`.
  The call at `0x2fd8ea4` (`e8 e7 d0 11 00`) reaches `0x30f5f90`.
  After success, the arm moves one word and two 16-byte chunks to
  `+0x4290`, then copies the remaining `0x1c0` bytes from `+0xb60`
  through `+0x1f40` to `+0x42b8`. Every accepted case compares all
  `0x1e8` bytes of the stored row against the visitor scratch in the
  same run. This equality includes padding and unused payloads.
* The compact and expanded named writers at `0x5480950` and `0x5481900`
  pass the field from `+0xba0` and `+0x1710` respectively. Their
  instructions at `0x5480f0e` and `0x5481ebe` both call `0x56782b0`.
  Its key at `0x9295fb` has length seven. A tail jump at `0x56782ec`
  (`e9 5f 36 48 00`) enters `0x5afb950`. The named arm loads 15 at
  `0x5afb97c` and calls `0x57ce100` to start the map.
* [members.tsv](members.tsv) records 15 source operands relative to
  `r14`, member calls, FDE targets, key address and length instructions
  and raw key bytes. The second member's operand starts an inlined
  iterator construction for `finished_deposits_data`. Its call consumes
  the iterator. The final call takes the base pointer itself.
  These are selected instructions, with no compiled-window claim.

The one-entry harness stops at the next Exchange loop iteration, before
the other required fields are checked. It keeps the reader's live heap
and uses the stored row at each writer offset. These assembled inputs
are an inference. The writers run with the core's `00 04 00 01 00`
options, preallocated output, modeled allocator and libc operations.
The other fields have explicit stand-ins except for the real empty
`aux`. Only bytes between the end of the `bridge2` key and the return
from its writer are retained. No bridge member has a stand-in.

## Results and implementation

[replay.tsv](replay.tsv) gives both integration inputs as hex, the two
canonical outputs and a refused nil value. The verifier constructs three
more boundary inputs. For each input the visitor consumes the entire
value, both writers emit the same bytes, and a fresh read plus both
writers reproduces them. No byte was masked.

| Constructed input | Input bytes | Named bytes | Distinguishing observations |
| --- | ---: | ---: | --- |
| [populated](populated-8.rmp) | 1,223 | 1,953 | Deposit, withdrawal and validator vote rows, both finished maps and a live `dvp` queue |
| [alternate](alternate-8.rmp) | 153 | 497 | Empty vote maps, nil `lfd`, two NaN payloads in `hsc`, negative zero `dvpd`, 32-byte UTF-8 name |
| [events](events-8.rmp) | 1,872 | 2,581 | Six event tags, five ordering fields, descending queue entries |
| [votes](votes-8.rmp) | 1,051 | 2,017 | Open decisions, reversed vote and voter keys, competing first and last key bytes |
| [limits](limits-8.rmp) | 784 | 1,453 | All eight `dvs` omission combinations, 16 epochs, least positive binary64, leap second, maximum words |

The Rust codec uses ordered maps for the emitted pair arrays. Observed
event ordering was `b, t, e, i, h`. Request and payload keys compared the
address before the integer. The `dvp` sequence kept input order. This
ordering model is inferred from the contrasting inputs above. The
tracker's `qst` distinguishes the string `N` from a map containing `Q`,
including `Q` with nil payload. The other vote values remain in `vts`
even in undecided states. Only the deposit tracker admitted the tested
nonempty `hvs`. Fixed 32-byte keys and hashes use 64 lowercase hex digits.
Signature quantities `r` and `s` use minimal lowercase hex with a single
zero digit for zero. The Rust words use display order. The short field
names and `r` variants describe wire data only.

[controls.tsv](controls.tsv) records single edits to the populated output.
Offsets are zero-based, and `-` is empty. The target refused 23 edits
plus the separate wrong-type nil. The 9 accepted edits each changed on
both writers. Seven regenerated the populated bytes. Setting `nv` to
zero omitted it, and changing `oaw` to an unknown key defaulted the flag
to false. Across these cases the verifier compared 38 writer runs.
The strict named API rejects all 32 edits by type, structure or canonical
re-encoding. Unit tests also reject all 2,450 proper prefixes of the
integration values and a trailing byte on each. Typed changes to the flag,
decision and statistics affect the output, and a nonfinite duration
fails encoding.

## Reproduce

Run from the repository root with the integrated typed core and the locked
dependencies. The Linux tests used the existing compiler profiles. The
integration test registered one supplemental entry for Exchange 8 with
the populated and alternate value files and assigned `bridge2.clone()`
on replacement. The test count in an integrated tree can grow as more
fields are added.

```sh
p=research/work-items/RE-009-node115-abci-bridge-checkpoint
m=src/node115-abci/src/state/named_checkpoint_typed
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 CARGO_NET_OFFLINE=true
python3 -B "$p/verify.py"
rustfmt +1.95.0 --edition 2024 --check "$m/bridge.rs"
cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --offline --locked --lib --test named_checkpoint_typed
cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --offline --locked --release --lib named_checkpoint_typed::bridge
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Add `--write` to the verifier command to regenerate the five values and
three tables. The log omits working directory prefixes and dependency
compilation lines. All 16 library tests and 12 integration tests passed
in debug mode. All five bridge unit tests passed again in release mode.
Rustfmt passed. Clippy completed with ten diagnostics outside the bridge
module, in `apply_block_115.rs`, `restore.rs`, `save_link.rs`,
`state_file.rs` and `state_records.rs`. With `-D warnings` the same
diagnostics caused exit 101. The compiler also reported five warnings in
vendored shlex 1.3.0. The dependency lock for this run used the supplied
upstream shlex entry. This packet makes no dependency changes.

## Limits

These are synthetic per-value observations. The harness bounds each
input plus its key to 4,096 bytes. Larger maps, all possible comparator
ties, the full error ABI, cross-field consistency, live restore,
signature validity, execution and state roots remain outside this check.
The Rust entry point expects canonical named data, narrower than the
observed visitor input language. No two-build binary comparison, helper
closure, data or relocation equality, whole-ELF identity, window
registration or gate change is claimed. The next check is to compare
these typed rows against an authenticated #115 checkpoint when one is
available.
