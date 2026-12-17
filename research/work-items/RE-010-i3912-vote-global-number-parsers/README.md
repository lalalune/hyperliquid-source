# RE-010 · #3912 · Number parsers of the vote_global executors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `action-wire`.
Question: what do the small functions after the `vote_global` executor 0x28cd7a0 do with the
text in a vote? The captured node was only read, never executed.

## Result

Three functions turn vote text into a 64-bit float. Each has two copies, one for the executor
0x28cd7a0 and one shared by 0x538cd30 and 0x5397b50. All six (2,620 bytes) equal one compiled Rust
source outside 34 relocation fields, and each field leads to the same function in every copy.

| Function in [app](app/src/main.rs) | Copies | Bytes | Text accepted | Result |
| --- | --- | ---: | --- | --- |
| `checked_number` | 0x28d8ad0, 0x53a2970 | 337 | `check_number` first | the number |
| `number_or_none` | 0x28d8c30, 0x53a2ad0 | 520 | `check_number` first | none for zero, else the number |
| `short_decimal` | 0x28d8e40, 0x53a2ce0 | 453 | at most 100 bytes | the number |

- `check_number` (0x41d5960) borrows the string. It refuses more than 100 bytes with error 0x158 and
  text whose decimal has no float value with 0xaf. The rest of its body was not read. `parse_number` (0x421e630) then takes the string.
- `short_decimal` parses with 0x43099f0 and converts with rust_decimal's `to_f64` (0x5c44b40). The error
  0xaf is built before the conversion is tested, so it is also released on success (0x42320d0).
- The 18 direct calls are the only ones in `.text`: six in each executor. In 0x28cd7a0 all six are in the
  arm of vote word 107, `QQ`, once for `short_decimal`, three times for `checked_number` and
  twice for `number_or_none`.

## What the code shows about the source

Only these forms gave the target's code among those compiled:

- The checked text comes back as `Result<String, Error>` from a validator that does `check(&text)?`.
  Checking and parsing in one function is 194 to 229 bytes long instead of 337.
- `short_decimal` passes the string to an inlined function that owns it. With the same statements in one
  body, the compiler emits a second landing pad (455 bytes instead of 453).

## Not matched: the paired dex limit

0x28d9010, 0x53a3370 and 0x53a43c0 (519 bytes each) set two limits at once, like the
[single limits](../RE-010-i3924-action-dispatch-perp-dex-limits-wave3/README.md) next to them. For all
dexs the pair goes to exchange +0x41c0 (+0x4d30 in the third copy) and each named dex keeps the larger of both
values at +0x488 and +0x490. For one dex the pair is stored there. A source of this shape gives 714 bytes,
because LLVM unrolls the loop twice. Only with the diagnostic option `-unroll-runtime=false` are all
three copies equal outside relocations. The single limits are unrolled in the target, so that option
is not the target's build, and no window is registered. About 50 forms of the loop were
compiled. Varying LLVM's unroll threshold shows that the target's loop must cost at least two
operations more than the closest of these.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) and [bodies.bin](bodies.bin) hold the compiled bodies with their
relocations. 2,484 of 2,620 bytes are raw-equal, and the other 136 are the relocation fields. No packet held
these functions before. No acceptance gate changes.

Test results and runtime logs: [offline.log](offline.log) has two clean builds with an empty Cargo cache, the
Rust tests and the Python tests. Those reject a change of any byte outside a relocation, any exchanged
destination, a shortened bound and a changed source body.

```sh
d=research/work-items/RE-010-i3912-vote-global-number-parsers
python3 -B "$d/verify.py"
python3 -B "$d/verify.py" --build work/vote-numbers   # a new directory
python3 -B tests/test_vote_global_number_parsers_115.py
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

rustc 1.95.0 (LLVM 22.1.2), edition 2021, `opt-level=3`, overflow checks, ThinLTO, 16 codegen units. All
dependencies are trees vendored under `src/`.

## Limits

- The bodies in [ext](ext/src/lib.rs) stand for separate target functions. They set the call shape and
  get no credit. The same holds for the payload variants of `Error`; only tags 0xaf, 0x158 and 0x1a2 are observed.
- Names are mine. What each field of `QQ` means is not established here.
- The executors themselves (135,006 bytes) are unmatched, so the component identity gate stays open.
