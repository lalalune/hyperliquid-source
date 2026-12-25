# RE-001 / #3906: foundation, wave 29: dropping expired entries

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The rebuilt function has the
size of the whole FDE and equals it in all bytes outside its operands, and every operand is proven. Its source is `Recent::prune` in
`harness/base/src/recent.rs`.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x23fea20`, drop expired entries | 2,792 | 2,676 | first party |

## What it does

Arguments: the state, the current time, an age in seconds (`f64`), a slab of 0x110-byte entries.

An entry is expired when `now >= at + age`, in milliseconds. The age is `round(seconds * 1000)`; a value that is not finite counts as 0,
others are limited to the range of `u64`. Times before 1970 count as 0.

1. `+0x20` of the state is the index of the oldest slab entry. Expired entries are skipped by their link (`+0x10`; their time is at
   `+0xb8`, in milliseconds). An index without an entry ends the list.
2. If step 1 skipped at least one entry, the queue and the map of step 3 are emptied.
3. `+0x30` is a queue of a 16-byte key and a 12-byte time, `+0x50` an `L1Map` from key to `u64`. Expired rows leave the queue. When the
   key of such a row was still in the map, all map entries up to and including that key are removed as well.

The key is a `u32` and a `u64`. It is ordered by **descending** `u32`, then by ascending `u64`.

Names of functions, fields and types are inferred. What the numbers in the key and in the map mean is not known.

## What the source form decides

Measured with this harness at 6 codegen units; score = share of equal instructions, registers and stack offsets ignored.

| Change from the harness | Bytes | Score |
| --- | ---: | ---: |
| none | 2,792 | 1.000 |
| the queue row's key copied before its time | 2,776 | 0.994 |
| `remove_entry` without `#[inline(always)]` | 2,489 | 0.889 |
| `saturating_add` instead of `overflowing_add` with a saturating branch | 2,936 | 0.884 |
| the age check in the module of its caller | 2,792 | 0.854 |

The age check must be optimized on its own and inlined at link time. Only then does the date arithmetic move behind the branches of the
seconds conversion, and only then is it not hoisted out of the first loop. `first_entry` has to test the ring with `front()`. Only 6 of
the unit counts 1 to 16 give the exact body. The forms are sufficient, not proven to be the original text.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no registry entry. chrono
  0.4.38 and num-traits 0.2.19 come from this repository. Nothing is linked into an executable or run.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- All 30 operands are proven: constants and panic messages by value, panic locations by file, line and column (`entry.rs` 210:39
  included), callees by their own bodies outside their operands or by a registered body.

`harness/base/src/l1_map` is taken from `src/node115-base/src/l1_map.rs`; `first_entry` and `key` are new. Build devices, not claims about
the node: the unit count, `keep`, `other.rs`, `#[inline(always)]`, and blank lines that keep `entry.rs` 210:39 in place. No component gate
changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
