# RE-004 #3908 • Which spot books contain a token?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base b2411b4d2c307050a1a887b5216611ea1fd3378d. This closes the
506-byte case left open by [the other filter](../RE-004-node115-token-pair-filter-collect/).
All addresses below are ELF VAs. Subtract 4096 for .text file offsets.

## Observations

In [spot preprocessing](../RE-010-node115-exchange-spot-preprocess/),
0x2bb34ce loads the array pointer from +0x3ae0 and the next instruction
loads the count from +0x3ae8. Multiplication by nine followed by a
five-bit shift forms a stride of 288. At 0x2bb350a the caller passes
begin, end, a vector reference and the address of the key to 0x234c8e0.

The first scan advances the cursor in the iterator. The word at item
+272 indexes 32-byte rows. Both scans check the index against the
vector length. Both bounds failures use 0x642fa68, which names
`l1/src/spot_meta.rs` line 590 column 25. Either word at row +0 or +8
can satisfy the comparison. A hit writes the index and item pointer,
once even when both words match. An empty result has capacity and
length zero and pointer eight. The first hit allocates 64 bytes and
sets length one. Later hits reserve with alignment 8 and element size
16 when full, then write the incremented length before looping.
The cleanup frees capacity times 16 bytes with zero flags and resumes.

## Reconstruction and controls

[books.rs](books.rs) uses the two-word predicate of the earlier MIT
filter and the initial vector move from [pair indices](../RE-004-node115-pair-indices/).
The type names and opaque fields are inferred. A direct generic call
in a scratch build gave 503 bytes and omitted the result pointer move.
Taking the function pointer through black_box preserves that ABI.
The connector and reserve anchor only retain specializations for
comparison. The target uses a direct call.

| Whole FDE, end exclusive | Raw equal | Four-byte fields |
| --- | ---: | ---: |
| 0x234c8e0..0x234cada | 470/506 | 9 |
| 0x231e050..0x231e0de | 130/142 | 3 |
| 0x231dc90..0x231dd79 | 217/233 | 4 |

[Raw sections](bodies.bin) and [records](census.json) retain offsets,
symbols, destinations and SHA-256 values. Two builds agree. Placing all
PC32, PLT32 and GOTPCREL fields using S+A-P with addend -4 reproduces
881/881 bytes. The verifier follows the two growth symbols, checks
seven dynamic slots and the resume PLT, compares CFI excluding trailing
zero padding and checks LSDA header and call-site bytes with no actions.
It rejects each address shifted by one and single-bit edits to every
placed byte. Recompiling to read the third word instead of the second
changes offsets 115 and 268 from 8 to 16 and fails qualification.
The Rust tests cover empty input, misses, either side, both sides,
repeated pairs, growth, and bad indices before and after allocation.

Only the filter has new credit. It has no other equal-sized masked FDE
match. The growth helpers and 501-byte collector receive no new credit.
No vtable operands occur here. The compiled diagnostic source differs,
and transitive allocator, panic, personality, indirect callers and
whole-ELF equivalence remain open. No gate changes. Next compare the
downstream collection at 0x2359710 and its dependence on 0x23e0c90.

## Reproduce

From repository root with Python 3.12, pyelftools 0.33, Capstone 5.0.7
and rustc 1.95.0. The script uses the pair-indices locked vendored
jemallocator 0.6.0 dependency and rustc ThinLTO with eight codegen units,
optimization level 3 and overflow checks. Only independent Rust tests run.
The reader and registration code follow the row-limit and price-triple
packets. See [offline.log](offline.log).

```sh
p=research/work-items/RE-004-node115-spot-pair-books
bash "$p/replay.sh" >work/pair-books.log
cmp work/pair-books.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x234c8e0 --stop-address=0x234cada artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2bb33a0 --stop-address=0x2bb350f artifacts/node/115/hl-node
make verify catalogue-check
```


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x234c8e0; the harness had that code in `books.rs`.
It is now `spot_meta::pair` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The Book collector closure reads both tokens through that lookup; bodies.bin is unchanged, census.json changed only in an anon symbol hash and source_sha256.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
