# RE-015 #3921: Referrer row dedup and token reply collector, and three open functions

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Two complete functions of the node equal functions that rustc 1.95.0 emits for the independently written harnesses of this packet.
Three more were tried and are **not** matched.

| Node function | End | Bytes | Raw equal | Result |
|---|---|---:|---:|---|
| 0x23180c0 | 0x2318514 | 1108 | 1051 | match |
| 0x236e390 | 0x236e74c | 956 | 891 | match |
| 0x26994a0 | 0x269974b | 683 | - | open, built 698 bytes, instruction similarity 0.943 |
| 0x2343d20 | 0x23441de | 1214 | - | open, built 1269 bytes, 0.663 |
| 0x2360db0 | 0x23614a0 | 1776 | - | open, built 1617 bytes, 0.717 |

A match means: equal length, equal bytes outside the relocation fields, every named symbol bound to one node address, equal unwind program and
exception table. "Raw equal" counts bytes that are equal without placing the relocations. All five addresses had no registered window on main 6a5c41a47f.

## Observations

- 0x23180c0 is called by 0x2daff70 (at 0x2daff9c), which is registered as the 20-byte key, 80-byte row L1Map collector. It compares neighbouring 20-byte
  keys and, for equal ones, exchanges the 80-byte rows and drops the earlier one. The dropped value has two dataless forms and one with a string and
  a vector of 88-byte items, each with a map.
- 0x236e390 is called by 0x2b91db0 (at 0x2b91e1f). It walks 0x78-byte buckets through 0x229b520 and writes 0x70-byte rows: two strings, two words, two ordered sets.
- 0x26994a0 is called only by 0x2360db0 (0x2360ef3, 0x2361223). It looks up two nested maps with a zero-size key and collects 20-byte keys into an ordered set.
- 0x2343d20 is called only by 0x2cfd240 (at 0x2cfd289). Its failed `unwrap` has the location `l1/src/spot_meta.rs:119:33`. It divides two integers by an
  entry of the table of 256 powers of ten at 0x7cab68, selected by the byte at +0x49 of a 0x158-byte row.
- 0x2360db0 is called only by 0x2666fe0 (at 0x26670c7) and writes 0xe0-byte rows; it converts a `NaiveDateTime` to milliseconds and clamps it at zero.

## Inferences

- The rows are a user with its referrer state, a listed token, and an open vote. All type, field and function names in the harnesses are guesses.
- 0x23180c0 is `Vec::dedup_by`, a sysroot generic. Its caller is registered under foundation, so foundation may be the better owner. The same holds for 0x2343d20.

## How the harnesses reach the node's code

These are devices of the build, not claims about the node's crates:

- The number of codegen units and the set of modules (`--features`) were searched until the code was equal; `cases.json` names them.
- The two matches use different orders of the two `L1Map` variants (`harness_tokens` large first, `harness_referrers` small first). Only one can be the
  node's order. The token collector does not use `L1Map` itself, so its harness says nothing about the order.
- `Rows::next` in `referrers.rs` is an opaque stand-in for the row source, and `votes::proposal`, `votes::passed` and `interest::active_days` in `harness` are
  extra users that only change inlining.

## Relocation destinations

The bindings in `cases.json` were read from the matched fields and then compared with the labels of the windows already registered at those addresses.
`records.json` (`referents`) states for each how far its identity is shown. Not shown by an equal body here:

- 0x2314b30 (drop of the reply vector; 284 bytes built, 86 in the node), 0x24722c0 (drop of an address set; 845 and 730), 0x231e050 (vector growth; 117 and 142).
- 0x2474870 (drop of the inner map): equal length, 18 fixed bytes differ.
- `_rjem_malloc`, `_rjem_sdallocx`, `_Unwind_Resume` and `memmove` are not compiled as Rust by the harness.

0x229b520, the `next` of the token rows, has an equal compiled body but no registered window. It was not part of this task and is not claimed here.

## Open functions

`near.py` builds the closest forms.

- 0x26994a0: 7 differing runs, equal exception table, different unwind program. The build merges the two stores of the `Option` tag into one; the node keeps a store of 0 and a
  store of 1. The rest is padding and one duplicated epilogue. About 40 source forms were tried; `?` and `match` forms give 710 bytes.
- 0x2343d20: the node keeps the two integer amounts in general registers across the vector growth and converts them after it. The build loads them
  into vector registers. The frame is 0x98 bytes in the node and 0xc8 in the build.
- 0x2360db0: similarity 0.717 with registers and 0.903 without them. The node inlines the drop of the voter set in its cleanup code
  (the loop over 0x2447f90); the build calls it. The growth step sits outside the loop in the node and inside it in the build. The variants of the action are not modeled.

## Unknowns

- The real names, the crates that own the row types, and the variants of the voted action.
- Why the node's compiler left the three functions above in their form.

## Files

`verify.py` replays the records (`--rebuild`, `--write`, `--controls`), `offline.log` is its real output, `registry-shard.json` proposes two windows. `verify.py` and `near.py`
are derived from RE-015-i3921-profiled-reads-r2d-115; `verify.py` is unchanged. The build folder is `HLM_TARGET`.
