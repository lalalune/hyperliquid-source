# RE-010 #3912 · Order settings in VoteGlobalAction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 41ba0f1e754. Non-UI. Static interpretation and offline Rust tests only.

## How do kkk and mmm reach the sweep controls?

The [DEX dispatch study](../RE-007-node115-dex-registry-sweep-dispatch/)
found the control offsets and two sweeps from internal words. The
[tracker study](../RE-001-i3914-tracker-modes-115/) found the names by
following the corresponding branches in JSON and MessagePack. This
[replay](verify.py) takes the first 24 bytes of each successful MessagePack
reader output, including the two tags and the active m payload, straight
into each of the three #115 vote executors.

| Wire | Type | Word | Flag | Value | Sweep for A, B, C |
| --- | --- | ---: | --- | --- | --- |
| kkk | TwapSettings | 124 | +0x39fd | +0x39d0 | 0x2bf8ae0, 0x54db480, 0x54db710 |
| mmm | TrailingStopSettings | 126 | +0xa71 | +0xa60 | 0x2bf9660, 0x54dcd30, 0x54dca80 |

A is 0x28cd7a0, B is 0x538cd30 and C is 0x5397b50. Add 0xb70 to
both state offsets in C. In each setting, e, n, t and m give inner
words 0, 1, 2 and 3. The first two write 1 and 0. The third writes 0
before the sweep, even on a previously clear flag. The last stores
the word if below 922337203685477580 and otherwise returns 0x154 with
that word at +8. A successful result has tag 0x1a2. The units are unknown.

The [72 rows](settings.txt) cover all four initial flag pairs and
six quantities per setting, including zero, both sides of the limit,
equality and u64::MAX. All 216 executions agree, including every byte
of the 0x6000-byte state before the callback and at return. The callback
checks its receiver and records the address and state without running
the sweep. The static interpreter inherits the [reader hooks](../RE-010-i3912-exchange-receivers-115/bole.py)
and [executor model](../RE-010-i3912-global-hl-only-perps-115/replay.py).
Inverting each of the six quantity branches separately changes the
status at equality. No captured ELF code was run.

## Ownership and limits

0x46b79c0 and 0x46af290 each read the full e/n/t/m variant set. The
[replayed name checks](offline.log) tie the respective JSON arms to
MessagePack selector indices 104 and 106 and the type names at
0x7db5f1 and 0x7db54d. The two selector tables in each child distinguish
the string and object forms. Under [R1](../RE-001-node115-ownership-rules/rules.md)
and the T3 assignments for both types, these readers are probably
action-wire. The shared labels alone would be ambiguous. The earlier
744-byte rebuilds still differ from the 805-byte readers. No added
byte windows, helper credit, runtime or identity claim.

[Exchange](../../../src/exchange/src/global_actions.rs) now maps the typed
actions to the [registry controls](../../../src/dex-registry/src/sweep.rs).
The Rust default gives blank controls, with no claim about genesis.
For t, use apply_order_setting with the relevant sweep. The general
apply_global path returns Unsupported before changing either setting
if a sweep would be needed. This is a local limitation. It is absent
from the six native sweep paths. The [Rust tests](../../../src/exchange/tests/global_order_settings_115.rs)
read the same wire bytes, reject truncations and check visible controls
at callback time, error details, unrelated settings and missing handlers.
The existing disabler packet was repinned to the shared source and replayed.

## Reproduce from the repository root

~~~sh
p=research/work-items/RE-010-i3912-order-setting-votes-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B research/work-items/RE-001-i3914-tracker-modes-115/verify.py
python3 -B research/work-items/RE-001-i3914-tracker-modes-115/replay.py
python3 -B -m unittest tests.test_l1_shared_tracker_modes_115 tests.test_dex_registry_sweep_dispatch_115
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline --test global_order_settings_115
cargo +1.95.0 test --manifest-path src/dex-registry/Cargo.toml --locked --offline --lib sweep::tests
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
~~~

[Offline output](offline.log) includes the longer Exchange test command.
Dependency warnings and compilation progress are omitted.
