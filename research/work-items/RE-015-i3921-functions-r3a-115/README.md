# RE-015 #3921: The user role lookup matched, and four info readers still open

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** One complete function of the node equals a function that rustc 1.95.0 emits for the independently written harness of this packet, built with
one changed LLVM option (below). Four more were tried and are **not** matched.

| Node function | End | Bytes | Built | Result |
|---|---|---:|---:|---|
| 0x2b7cdb0 user role | 0x2b7d096 | 742 | 742 | equal outside 9 bound fields (706 bytes equal unmasked); unwind program equal; no exception table on either side |
| 0x297b8c0 perpDexLimits | 0x297bb4d | 653 | 653 | open: 4 instructions differ; unwind program and exception table equal |
| 0x297bcb0 settled outcome | 0x297bf9b | 747 | 733 | open: 17 node and 12 built instructions differ |
| 0x297bfa0 perpAnnotation | 0x297c428 | 1,160 | 1,181 | open: 88 node and 90 built instructions differ |
| 0x2b7ca30 coin answer | 0x2b7cdad | 893 | 877 | open: 99 node and 100 built instructions differ |

**Build option.** The match needs `-Cllvm-args=-import-instr-limit=90`; LLVM's default is 100. With the default the build has 745 bytes: the lookup
0x3ed25b0 is then imported, its attributes become visible, and the third copy of the user is dropped. The limits 60, 70 and 80 give 559 bytes. The option only moves the
ThinLTO import threshold. It is a stand-in for the size and the place of the surrounding code of the node; the node was not shown to use it.
It is recorded in `cases.json`.

## Observations

0x2b7cdb0 (reply, ledger, pointer to a 20-byte user) looks the user up in this order. The order and the tags are those of RE-012-i11361-agent-role and
RE-012-i11361-user-role; this packet adds the code.

| Step | Field | Callee | Tag |
|---|---|---|---:|
| agent | index map at +0x46f0 | 0x4716b00 | 2, with the owner's 20 bytes at +1 |
| vault | L1Map at +0x1588, 0xb8-byte values; tree searched inline | 0x24cd450 for the ring | 3 |
| sub-account | index map at +0x4810, 0x30-byte entries, index checked | 0x4717440, 0x3ed25b0 | 4, with the master's 20 bytes at +1 |
| user | index map at +0x14d8, key at +0x48 of an entry | 0x2b6e540, 0x26fe6d0 | 1, else 0 |

Others:

- 0x297bcb0 (reply, outcome id, database only flag, chain): the id must be below chain+0x238 (else error 0xfc) and must not be in the index map at chain+0x168 (else
  error 0xfe). On a miss an error 0xfc is built and released by 0x46ec470, another copy than the 0x29ec3c0 that releases the returned errors. Ids 0 to 2 give no
  reply when the byte at chain+0x170a is 2. With the flag set the reply has no data. Else the record from the map at chain+0x438 goes to 0x2f17800 and the map at chain+0x480
  gives an optional u64.
- 0x2b7ca30: DEX name before the first colon, 0x446af70, 0x421a8b0, row asset / 10000 of the vector at chain+0x1330, then a lookup 0x2c65980 for the user, or for a
  lazily made address when the user is zero or 0x4faec93ff98ab58bacb93dda550bcb8294e590ee, and the text from 0x2ed5b30.

## Source shape that decides the bytes of 0x2b7cdb0

- The three keyed lookups are small inline methods that take the user **by value**; the last one takes the parameter itself. With copies made in place the tag is stored
  once per arm (745 or 746 bytes).
- The address type hashes its bytes without a length, as 0x4717440 does.
- The map crate is `indexmap` 2.10.0 with `hashbrown` 0.15.4, from the vendored sources in `src/`. The panic location 0x6493b30 (`indexmap/src/map.rs` 762:26) fits `get` of 2.10.0 and not that of 2.5.0 or 2.7.1.
- `more` in `harness/src/user.rs` keeps the hash and the lookups out of line. It stands for the other users of the maps.

## Open functions

`near.py` rebuilds the harness and prints size and instruction differences; `-d` lists them.

- 0x297b8c0: the two lanes of one two-lane conversion (+0x478 and +0x488) are swapped, as in RE-015-node115-info-api-dex-limits-reader-297b8c0. Five more orders of the reply fields
  and seven more forms of the reply expression were tried. None swaps the lanes; three orders and two forms leave the same 4 instructions, the others are further away.
- 0x297bcb0: the node moves the 0xb8 bytes after the first word of the record through a second stack slot before it tests for a missing record, so two slots of 0xc0 bytes are enough.
  The build moves them once and uses three. Its exits for the refusals differ too. About thirty forms were tried.
- 0x297bfa0 and 0x2b7ca30: the node keeps the char searcher in a stack slot of its own and gives the result of 0x421a8b0 the lowest large slot. The build shares slots between the searcher and
  the lookup result. Seven ways to take the name before the colon were tried for 0x2b7ca30. No new form of 0x297bfa0 was found; its code is that of the earlier packet.

## Inferences

All names, and the reading of the maps as agents, vaults, sub-accounts and users (from the serializer names in RE-012-i11361-user-role). One compiled body can fit several types.

## Unknowns and placeholders

- `owner_of_agent` stands for the `IndexMap::get` at 0x4716b00 and is tied to it only by its place in the caller. The other callees with a body in the harness were
  compared with the node; `records.json` lists the result for each under `referents`.
- The value types of the maps are opaque words. Only their sizes are observed; for the user map only the key offset is.
- The harness bodies behind the open functions are placeholders.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and objdump:

```sh
python3 -B research/work-items/RE-015-i3921-functions-r3a-115/verify.py --rebuild --controls
python3 -B research/work-items/RE-015-i3921-functions-r3a-115/near.py
```

`verify.py` alone replays the stored body. The build is offline; `HLM_TARGET` moves the build folder. The harness is never linked, so `harness/jemalloc-sys` only declares the jemalloc
functions. The controls corrupt the stored body, a field, a binding, the unwind program or a constant, and each must be rejected. `registry-shard.json` is a proposed registry shard; it is not registered.
