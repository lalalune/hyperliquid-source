# Two info-api functions: a settled question read and the JSON answer (#115)

Issue #3921. Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node was only parsed and disassembled, never run. The Rust in `harness/` and `web/` is independently written; no target bytes are in it.

| Function | End | Bytes | Raw equal | Result |
|---|---|---:|---:|---|
| 0x2a3a2c0 | 0x2a3af66 | 3,238 | 2,986 | equal |
| 0x2e49700 | 0x2e4a270 | 2,928 | 2,625 | equal |
| 0x2a3f6f0 | 0x2a4031d | 3,117 | - | open: 3,082 bytes built, 80 differing runs |
| 0x2a5b8c0 | 0x2a5c2dc | 2,588 | - | open: 2,513 bytes built by r2d; a probe here gave 2,549 |
| 0x2c65980 | 0x2c66554 | 3,028 | - | open: read, nothing built |

"Raw equal" counts the bytes that agree without masking; every byte that differs lies in a relocation field. `records.json` lists every field with its symbol
and node address. One symbol always resolves to one address. "Runs" are differing instruction runs with branch targets left out.

## Observations

- 0x2a3a2c0 is a closure run by the profiled lock, as in RE-015-i3921-profiled-reads-r2b-115. Under the guard it takes the chain box (lock+0xb00) and an id. An id at or
  above chain+0x240 is refused with tag 0xfd, an id missing in the index map at chain+0x1b0 with 0xff; both refusals are released and the reply is empty. If the captured
  flag byte is clear, the value found is looked up in an index map at chain+0x4c8 with 0x60-byte entries, and 0x2f17210(reply, id, row) builds a 0x58-byte record. The
  reply is 0x60 bytes: that record or nothing, then the id. Its release is 0x29e1400, which ends in a jump to the B-tree map release 0x24722c0.
- 0x2e49700 serializes into a `BytesMut` of 128 bytes and answers with `application/json`, or on failure with status 500 and the error text as plain text. A null is
  written for two cases, which fits an optional JSON value.
- 0x2c65980 names `l1/src/dex_registry/clearinghouses.rs`:11:29, `l1/src/qtys/impl_ntl.rs`:70:1 and `l1/src/qtys/impl_wei.rs`:6:1. It indexes 0x510-byte rows at
  chain+0x1338 with an `expect` on refusal 0x156, calls 0x2c64870 for a value with three sorted-row or B-tree maps, reads one row from each, adds with saturation
  and a report on overflow, divides by 100 (`shr 2`, multiply by 0x28f5c28f5c28f5c3, `shr 2`) and subtracts twice.

## Source shape that decides the bytes

0x2a3a2c0:

- The 0x58-byte record must own a map whose release may unwind (two strings, two words, a `BTreeMap`). With a third string in its place the build had 3,162 bytes and 118 runs;
  with the map it is equal. This agrees with the registered release 0x29e1400.
- The id is the first argument of 0x2f17210 and the row the second.
- The row type and its `get` are in the crate that owns the other maps, so that `IndexMap::get` is inlined and `get_index_of` stays a call. indexmap is 2.10.0: its
  `map.rs`:762:26 is the bounds failure location in the node (0x6493b30).
- `keep` in `reads.rs` holds a second user of the reply's release. Without it the release was folded in.

0x2e49700 is `Json<Option<serde_json::Value>>::into_response` of axum 0.6.20, with serde_json 1.0.151 and bytes 1.11.1. bytes 1.12.2 inlined the buffer writes differently.
`Held` in `web/routes/src/lib.rs` is a build device and no claim about the node. It gives the releases of a JSON value and of an I/O error a second user in the codegen unit of
`Json<T>`, takes the address of the latter, and calls the text conversion directly so that ThinLTO imports it. Without that direct call the build had 2,944 bytes and 7 runs.
No compiler option beyond the established ones is used (`-Cllvm-args=-import-instr-limit=142` gave the same result without the call, but nothing supports that option).

## Inferences

All type, field and crate names of `harness/`. That 0x2a3a2c0 answers for a settled question is read from the registered labels of 0x2f17210 and 0x29e1400. The type `Option<Value>` is
inferred from the equal body; another type with the same layout and serialization could give it too. "Clearinghouse", "ntl" and "wei" for 0x2c65980 come from its locations.

## Unknowns and placeholders

- `closed_info` (0x2f17210), `sampler::sample_one_in` (0x1562120), `sampler::record` (0x4771f70) and `REPORT` (0x64f01c0) are placeholders tied to the node by their place in the caller. `referents` in
  `records.json` says for every referent whether the harness also compiles an equal body. 17 of 46 are not "equal body": placeholders, statics, imports, and callees this build shapes differently.
- The refusal releases 0x29ec3c0 and 0x46ec470 and the hash 0x47172c0 (355 bytes built, 371 in the node) are bound, not matched.
- Two compiler symbols of the hash resolve to the single node function 0x47172c0.
- The function table for static `Bytes` at 0x6451328 is checked entry by entry. Its fourth entry 0x2e22480 is registered under another name, with the same body.

## Closest forms of the open functions

0x2a3f6f0: r2b's table stands. The node keeps the captured string in a slot (rsp+0x40) after its length test and reloads its parts; on unwind it reloads only the capacity.
Tried here as functions of the crate `l1` that take the string by value or by reference, each as plain, `#[inline]` and `#[inline(always)]`:

| Body | Built | Runs |
|---|---:|---:|
| early return, `?` | 3,194 inlined; 2,481 as a call | 80; 50 |
| the string passed through `identity` first | 3,194 | 80 |
| `if`/`else` with `match` | 3,025 | 82 |
| `if`/`else` with `map`, or a borrowed string | 3,041 | 93 |

0x2a5b8c0: the body as a function taking the user by value, in the reading crate of r2d's harness. `#[inline]` and `#[inline(always)]` give r2d's 2,513 bytes; a plain function gives
2,549 bytes and 458 of 462 instructions, still 69 runs. Passing the vector through `Vec::from` or `identity`, or returning a pair, changes nothing. These probes were built in a scratch copy
and are not part of this packet.

## Reproduce

```
HLM_TARGET=<folder> python3 -B research/work-items/RE-015-i3921-functions-r4d-115/verify.py --rebuild --controls
HLM_TARGET=<folder> python3 -B research/work-items/RE-015-i3921-functions-r4d-115/near.py
python3 -B research/work-items/RE-015-i3921-functions-r4d-115/verify.py
```

The first builds both harnesses offline with rustc 1.95.0 and compares them with the node: length, every byte outside relocation fields, every symbol's address, constants, function
tables, jump tables, unwind program and exception table. Its controls corrupt each of these and must be rejected. `web/` takes its crates from the local cargo registry at
the versions and checksums in `web/Cargo.lock`; `harness/` uses vendored crates of this repository. `near.py` reports the distance of 0x2a3f6f0. The last command replays the stored
bodies without a compiler. `registry-shard.json` holds the two proposed registry entries.
