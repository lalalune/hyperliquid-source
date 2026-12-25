# RE-015 #3921: Three profiled read closures of the info service matched, and two open

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Neither the node nor the harness is run. No gate is requested.

**Result.** Three complete functions of the node equal functions that rustc 1.95.0 emits for the independently written harness of this packet. Two more were
tried and are **not** matched.

| Node function | End | Bytes | Raw equal | Result |
|---|---|---:|---:|---|
| 0x2a3bf20 | 0x2a3c5f8 | 1,752 | 1,554 | equal outside 50 bound fields, unwind program and exception table equal |
| 0x2a35de0 | 0x2a366a0 | 2,240 | 2,036 | the same, 51 fields |
| 0x2a391b0 | 0x2a39b76 | 2,502 | 2,300 | the same, 51 fields |
| 0x2a37270 | 0x2a37dbb | 2,891 | - | open: equal length, unwind program and exception table; one store is out of place |
| 0x2a3a2c0 | 0x2a3af66 | 3,238 | - | open: 2,728 bytes built |

"Raw equal" counts the bytes that agree without any masking; every byte that differs lies in a relocation field. `records.json` lists every field.
Its fields are the node addresses that `cases.json` binds to each symbol, so callees are tied to the node by place and not by content.

## Observations

Each function is the closure that the profiled lock runs inside an outer lock scope. The chain is the box at lock+0xb00.

| Function | Captures after lock and call site | Reader | Reply |
|---|---|---|---|
| 0x2a3bf20 | 20-byte user | 0x2b91990 (reply, chain, user) gives 0x30 bytes | 0x20 bytes: first word converted to a double and divided by 100, three words copied |
| 0x2a35de0 | 20-byte user | 0x4716880 (chain+0x47c8, user), then collector 0x236be20 over 0x40-byte rows | 0x70 bytes with a vector of 0x110-byte rows |
| 0x2a391b0 | 20-byte user | 0x2b807f0 (reply, chain, user) gives 0x50 bytes, then collector 0x2380f50 over the 0x510-byte rows of the vector at chain+0x1330 | 0x68 bytes: summary, then a vector of 0x38-byte rows |
| 0x2a37270 | u64 index | index below chain+0xb8 and not refused by 0x3c07600 (chain+0xd8), else error tag 0xfa is made and dropped; keyed table at chain+0x398 (ring of 0xa8-byte pairs or tree); value+0x20 is a table of 0x28-byte pairs, collected by 0x2cfd240 | 0x20 bytes, two spare tag values |
| 0x2a3a2c0 | u64 id, flag | id below chain+0x240, else error tag 0xfd; index map at chain+0x1b0 must not hold it, else error tag 0xff; unless the flag is set, index map at chain+0x4c8 and 0x2f17210 (reply, entry, id) | 0x60 bytes, two spare tag values |

## Source shape that decides the bytes

One lock shape gives all three matches and the closest forms of the open ones:

- The part under the guard is always inlined and hands the reader the **guard**, not the state behind it.
- The entry time and the overlap with a waiting writer are plain functions of another crate (`sampler`). The reading crate is simplified with calls in their place.
- Acquisition and both clock reads sit in one always-inlined helper; sampling and the report are separate parts. The call-site copy is declared before the reply and filled as the last argument.
- 0x2a35de0: the copy of the user ends with the lookup, so the lookup is a function of its own that takes the user by value.
- 0x2a391b0: the summary goes through a plain wrapper of another codegen unit (`portfolio::total`). That import brings the attributes inferred for `summary`
  along, and only then is the captured user passed without a copy. Calling `summary` directly gives 2,509 bytes, or 2,526 when it shares the closures' unit.
- 0x2a37270: lookup and rows share one slot for the index, and the row iterator is built in a plain function (`model::rows`).

Forms of the part under the guard, built with everything else equal (bytes; "=" is a full match):

| Function | `let else` (used) | The same, value in a variable | `if let` / `else` | One read, entry time optional | `match`, value in a variable |
|---|---:|---:|---:|---:|---:|
| 0x2a35de0 | = | not recorded | = | 2,099 | 2,234 |
| 0x2a391b0 | = | = | 2,481 | 2,056 | 2,339 |
| 0x2a3bf20 | = | not recorded | 1,549 | 1,499 | 1,549 |

## Open closures

`near.py` rebuilds the harness and prints size, instruction count and differing runs. Its output is in `offline.log`.

- 0x2a37270: 591 instructions on both sides. On the path without tracking, the node stores the reply's first two words at rsp+0x30 and rsp+0x38 and then its
  16-byte tail at rsp+0x40 (0x2a373ee); the harness stores the tail first. 15 fixed bytes differ. About thirty reader forms and five forms of the part under
  the guard were tried; the closest ones all leave this same difference. **It is not a match and is not in the registry shard.**
- 0x2a3a2c0: the node has the lookup of the first index map inside the closure, with the short cut for a map of one entry, and fetches the second map's entry by index
  with a bounds check. The harness calls both lookups. Only a few reader forms were tried.

## Inferences

All names, the meaning of every reply and the reading of the 0x30-byte record as a rate limit in hundredths. The error type is modeled as a u16-tagged enum of 0x70 bytes with
tags up to 0x1a1; only its size, alignment, tag values and separate release are observed. One compiled body can fit several types.

## Unknowns and placeholders

- The harness bodies of `limit`, `find`, `sub_account`, `position`, `dex_row`, `portfolio::summary`, `sampler::sample_one_in`, `sampler::record`, `sampler::closed` and
  `sampler::describe`, and the payloads of `ActionError`, are placeholders. This packet matches none of them, nor the collectors and releases that the closures call.
- `summary` only reads the user in the harness. The match needs that property of 0x2b807f0; its body was not checked for it.
- The outer lock scopes and the vtables of the lazy report are not claimed.
- Only 16 codegen units were built.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
python3 -B research/work-items/RE-015-i3921-profiled-reads-r2a-115/verify.py --rebuild --controls
python3 -B research/work-items/RE-015-i3921-profiled-reads-r2a-115/near.py
```

`verify.py` alone replays the stored bodies. The build is offline and uses the vendored crates in `src/`; `HLM_TARGET` moves the build folder. The controls corrupt
a stored body, a field, a binding, the unwind program or the exception table, and each must be rejected. `registry-shard.json` is a proposed registry shard; it is not registered.
