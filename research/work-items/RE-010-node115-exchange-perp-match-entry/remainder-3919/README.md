# RE-010 #3919 · Exchange remainder after the last crossing level

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Replay of `db71d4377938a59786773ef816b8c4007cd6d0ac` with identical Rust.
[Before](before.log) and [after](after.log) record the tested main revision,
target and source hashes. Main handled the first opposing level and initial
rest but had no decision for the live quantity after crossing levels ran out.
The original investigation used the starts of perp_retry.rs and
perp_remainder.rs at `7adac285933c50483f273e3400e0e67514ae64f7`
as address leads only. No PR or captured code ran.

## Observations

[Selected instructions](static.log) use ELF VAs. The call at 0x23ea90b
enters the unwind range [0x23ebea0,0x23f0a75). The five relative dwords
at 0x5ec788 send selectors 1, 3 and 4 to 0x23ec5ce and 2 to 0x23ec643.
Selector 0 also reaches 0x23ec643 on the noncrossing edge at 0x23ec5ef.
0x23ecc95 inverts the low bit for rsp+0x200. Zero live size at
0x23ed8f8 clears that byte via 0x23ed9ae. Iterator exhaustion and
out-of-limit levels branch to 0x23eda29.

Two 0x90-byte copies via slot 0x64df508 move rsp+0x178 through +0x7b0
to +0x6f8. Thus +0x198 (incremented per 0x278-byte record at 0x23ed6c4),
+0x1d8 (live size) and +0x200 become +0x718, +0x758 and +0x780.
The loop reads each separately. The record source at 0x23ed6b6 is
rsp+0xcd0, the [paired fill](../fill-users/README.md) at 0x23ed295.
Its +0x250 quantity loads into R12 at 0x23ed1e4 for the subtraction
at 0x23ed240. This ties the count to appended records independently
of the size change. The [parent packet](../README.md)
grounds the ordinary descriptor, price helper and count gate.

| Branch | No records | Nonempty |
| --- | --- | --- |
| Rest disabled, 0x23ee2c3 | high bit plus 8 | 0x23eec7d |
| Count failure, 0x23ee302 | propagate helper tag 24 | reload success tag 27 at 0x23ee4d0, branch via 0x23ee718 |
| Price failure, 0x23ee3b5 | 0x23ee554 builds tag 19 | 0x23ee6ba clears r12d after cleanup and reaches 0x23eec7d |

The crossing price store at 0x23ecf0b targets +0xbd0. Rest copies
the original descriptor from RBX twice, so its +0x90 reaches +0x840,
then R13 and R8 at the price call. The risk input at 0x23ee00b gets
+0x758 and saved +0xa0 separately, followed by that limit.

## Inference and controls

`src/exchange/src/perp_match_entry.rs` now shares the resting decision
between initial noncrossing entry and a caller supplying an exhausted
sweep. A recorded fill preserves the order outcome on late refusal
and leaves no resting candidate. Missing local state still errors.
The caller must supply the post-sweep account state and record presence.
The test holds four lots fixed while toggling record presence, crosses
999/1000 open orders, and checks 125/126 against a 100 reference with
width 0.25. It retains 15 requested lots after clamping to 10 and
leaving four. Synthetic inputs isolate branches without claiming all
combinations occur. The size upper bound and user check are Rust guards.

## Reproduce from the repository root

```sh
b=artifacts/node/115/hl-node
sha256sum "$b"
make index fde-index
grep -E '^0x(23ea310|23ebea0|2a82220)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '00000000064(df508|e5a70|e5ad8) '
objdump -s --start-address=0x5ec788 --stop-address=0x5ec79c "$b"
objdump -d -Mintel -w --start-address=0x23ea310 --stop-address=0x23f0a75 "$b"
objdump -d -Mintel -w --start-address=0x2a82220 --stop-address=0x2a825b2 "$b"
cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml --lib perp_match_entry
cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml --test trading
cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml --lib
rustfmt +stable --edition 2021 --check src/exchange/src/perp_match_entry.rs
```

[Before](before.log) includes the base filter, then the base with
`use node115_assets::Sz;` and the new test module appended (E0599).
Each control uses the same focused command with one change to the candidate.

* **size** substitutes `if remaining.0 < order.lots {` for `if has_fills {`.
  Four lots with no record incorrectly returns success.
* **price** deletes `entry.price = Px(order.price);` and returns 100 for 125.
* **order** moves the allows_rest block after the price check. Missing
  market state then masks rejection 24 at 1,000 open orders.

The focused test passed, as did all 23 trading and 5 library tests
(including the focused test) on stable 1.97.1. Logs omit build noise,
local paths and unrelated instructions. All 172 prior instruction lines
matched fresh objdump output. The selection adds 35 lines for data flow
and branches. No operand masks or compiled identity comparison.
No gate change. Forced stops, sweep production, reservation failures
and final events remain open. Next trace the record-count branch at
0x23ee697 after risk refusal.
