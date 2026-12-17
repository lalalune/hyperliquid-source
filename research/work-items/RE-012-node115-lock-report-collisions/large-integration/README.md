# RE-012 #3911 | Which payload survives the 21st site?

Transport, Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `af655aab0831d48e5d8ded5f9c9492b155cb378c` covered distinct
keys at 21 and collisions at three. This checks the existing Rust
`compute_write` drain and `delay_report` together and updates its comment.

## Evidence

[Offline results](offline.log) replay the [sort trace](../large-sort/README.md)
and the [collapse disassembly](../README.md). The compare at 0x476bf18
counts inputs. At 21, 0x476bf37 calls through 0x64eb170 to 0x476cbd0.
In the controlled forward order the first two keys descend and the third
rises. In reverse they rise then fall. Either initial run is shorter than
11, giving one 21-row leaf at 0x4769970. The two halves merge with the
left row first on front ties and the right row last on back ties
(0x4769d80, 0x4769dfa). The independent leaf model places the three
equal keys at zero-based slots 7–9. The first replacement stores 16+8
payload bytes at 0x477c769 and 0x477c779. The next swaps the remaining
row into the same slot at 0x477c80b–0x477c83d. Thus the last tag wins.

The fixture seeds 21 distinct typed samples. Callers a/b and a:b at
line 7 and the literal a:b:7 collide. The test checks that the first
write empties the accumulator and returns all entries intact. It checks
the actual consumed map order once, then replays controlled orders.
All three controlled reports have the same 19 ordered names, including
the distinct literal a/b:7 and a longer key with a trailing NUL.

| Input | Tied tags in drain order | Retained count, total seconds, max seconds |
| --- | --- | --- |
| First 20 | 0, 9 | 11, 59, 31 |
| All 21 | 0, 9, 20 | 22, 70, 20 |
| All 21 reversed | 20, 9, 0 | 2, 50, 40 |

## Offline replay from repository root

```sh
make index fde-index
q=research/work-items/RE-012-node115-lock-report-collisions/large-integration
RUSTUP_TOOLCHAIN=stable bash "$q/replay.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

[Commands](replay.sh) use the installed Rust 1.97.1 because 1.95.0 was
unavailable locally. Both locked offline builds use the same dependencies
and differ only in the two lock source files. Default and profiled-lock
tests rose from 13/16 to 14/17. In scratch copies the new test rejects
reversing inputs only above 20, replacing just the count, cloning without
emptying the map, and descending order. The unchanged copy passes.
Full Cargo logs and disassembly go to `work/lock-integration/`.

This checks normal returns with synthetic samples. No captured execution,
new byte comparison, masks or gate change. The earlier helper comparisons
reuse observed relocation destinations. The next question is which bucket
orders the #115 map can emit. No insertion or chronological priority,
concurrent collector equivalence or downstream serialization is inferred.
