# RE-001 #3906 · Which MessagePack map readers consume Hint and StakingLink?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Reference tree e1e6e4872834128cc54bb93a5506454a81153a77,
with the CFI comparator from the adjacent foundation-json-time packet.
The foundation-owner-evidence functions.tsv classified these as map readers
by the duplicate-key path. The serde-name-arrays sites.tsv gave table leads.
Neither established the key types or reproduced these complete functions.

## Evidence

ELF virtual addresses, half-open .eh_frame FDEs. Each has a different compiled
STT_FUNC and one checked direct call in the indicated caller. No twin reuse.
Main at 098e03b3b4 already registers 0x373b610 as node115-foundation-l1-map-serde-373b610.
The replay checks it as the bare String control, then excludes it from
bodies.bin and census.json. The other two visitors add 1,799 bytes,
1,669 raw equal and 1,667/1,667 equal outside 33 relocation fields.

| visitor | caller + call VA | inferred row | bytes | raw equal | equal outside relocations |
|---|---|---|---:|---:|---:|
| 0x37341d0..0x3734581 | 0x3201a60 at 0x3201b95 | UnvalidatedKeyword, Hint | 945 | 870 | 869/869 |
| 0x3738310..0x3738666 | 0x32c00d0 at 0x32c0205 | User, StakingLink | 854 | 799 | 798/798 |
| 0x373b610..0x373b9b6 | 0x3344890 at 0x33449c5 | String, Hint | 934 | 863 | 862/862 |

The first visitor passes UnvalidatedKeyword at 0x7d2c34 to 0x2f625f0,
which calls 0x3220210 at +0x3c. The third calls 0x3220210 directly.
Both pass Hint at 0x45a0d8 and the same seven entries at 0x648b458 to
0x2f35320. The compiled table matches in order, length and content,
including uInt and uDecimal. The extra wrapper explains the two different
key paths. Their 32-byte rows cap the initial allocation at 0x8000 rows
(+0x19 and +0x1f), branch around allocation for zero (+0x30 and +0x33)
and use separate growth slots resolving to 0x43bbe20. Both free strings
through r15 loaded from 0x64df4a0, then use different vector cleanup
destinations on unwind. The shared error text is at 0x79dce8.

The second passes User at 0x45a0ec to 0x2f660a0. It passes StakingLink
at 0x7db4b0 and a three-entry table at 0x6491e68 to 0x2f3c870. Following
that decoder's calls yields both the field strings and the corresponding
one-element variant diagnostics (exact LEAs in offline.log).

| arm | reader | field |
|---|---|---|
| Requested | 0x31311b0 | staking_user |
| TradingUser | 0x30a8750 | staking_user |
| StakingUser | 0x338e710 | trading_user |

The compare at +0x1e caps the initial allocation at 0x63e7 rows,
floor(1 MiB / 41). The zero branch at +0x2e bypasses allocation.
The growth helper 0x43bc7c0 independently sets r9d to 41.
These are allocation limits, not maximum decoded map lengths.
The Rust field model is inferred from these strings, row packing and
the compiled result. Source spellings and the original crate graph remain unknown.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0
(59807616e1fa2540724bfbac14d7976d7e4a3860, LLVM 22.1.2), GNU c++filt 2.42,
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Use two fresh output
directories and normal Python assertions. No executable produced here is run.

```sh
p=research/work-items/RE-001-node115-foundation-rmp-hint-staking
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/hints11-$i"; done
python3 -B "$p/replay.py" work/hints11-1 work/hints11-2 >work/replay11.log
cmp "$p/offline.log" work/replay11.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

The filtered capture used replay.py with --write and work/hints11-1 and
work/hints11-2. The same census.py command with --register updates the
foundation shard and index. Run make catalogue after registration.

## Implementation and comparison

src/lib.rs derives the enum and key readers and exposes typed Vec and
L1Map consumers to instantiate growth and construction outside the visitor.
src/main.rs specializes the MIT RE-008-alt-exchange-book-rmp harness L1Map
visitor with vendored serde, rmp-serde and jemalloc. Cargo.lock and build.sh
pin the offline probe. Release uses opt-level 3, overflow checks, ThinLTO,
v0 symbols, x86_64-unknown-linux-gnu and saved objects.

bodies.bin holds the two newly registered compiled bodies. census.json records both hashes, raw
differences, relocation fields, symbol names, resolved addresses and LSDA
bytes. Two builds must agree on both files. Of three selected bodies,
zero are raw equal, three qualify and zero are unmatched. 2,532/2,733 raw
bytes and 2,529/2,529 bytes outside 51 four-byte PC32, PLT32 and GOTPCREL
fields match. All addends are -4. The replay checks ordered destinations
after GOT resolution, compares each compiled string or relocated variant
table, and rejects flipping each displacement even when masking accepts it.
It also rejects a shifted extent, opcode corruption and a changed first
variant pointer. LSDA bytes match. CIE/FDE checks omit only the personality
pointer, CIE reference, initial PC and LSDA pointer, checking their roles
separately. The target personality slot 0x64efa28 resolves to 0x5cad7b0.

## Results and limitations

Helper comparisons in census.json are unregistered diagnostics using the
same symbol as the visitor relocation. User and String readers, both growth
layouts, both Vec drops and the custom error constructor qualify by bytes.
No recursive binding or unwind claim for these helpers. The two Hint
builders compile to 422 vs 455 bytes each, the StakingLink builder to
456 vs 453, the keyword decoder to 579 vs 966 and the Hint and StakingLink
decoders to 555 vs 608 and 546 vs 555 respectively. Do not extend the
visitor result to those functions. No visitor vtable operand was observed.
Allocator bodies, indirect dependencies, final link layout, broader data
and vtable closure, behavior and whole-ELF identity remain open. No gate
change. Next compare the newtype path's alternate decoding branch at
0x2f625f0 with the bare String reader.
