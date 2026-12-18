# RE-008 #3926 · Which consensus error does the state diagnostic format?

Consensus, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ec4ee7ca49. ELF virtual addresses with exclusive ends.
One new relocation-qualified first-party FDE, no milestone change.

## Evidence

At 0x2e1d1c8 in 0x2e1b6b0..0x2e1da0e the code takes the address
of 0x6451a60. The next LEA references 0x6451ba0, a Location for
`node/src/consensus/state.rs` line 123 column 106. The first table
has RELATIVE drop and method pointers to 0x2dfa490 and 0x2e30d40,
size 72 and alignment 8. This is a vtable reference. The diagnostic
need not run for every invocation of the enclosing function.

The method at 0x2e30d40..0x2e31cbf reads a byte at +0 and dispatches
through signed dwords relative to 0x6162e4. [offline.log](offline.log)
pairs all 46 tags with a decoded instruction boundary, the offset of
the first literal operand and its name. All 184 table bytes agree
after placing the local PC32 entries. The table and method establish
the native Debug dispatch for valid values. Wire discriminants and
behavior for invalid tags are outside this comparison.

* Tag 0 reaches 0x2e30d63. The Hardfork fields are at +8 and +24.
  Their Debug slots select 0x2e33800 and 0x2772400.
* Tag 12 reaches 0x2e311e0 and uses the named field `qc_round`.
* Tag 16 reaches 0x2e30f5c. The first string table at 0x6452720 has
  a drop pointer to 0x2df70d0 and a method pointer to 0x2cefcd0.
* Tags 19 and 32 reach 0x2e3173d and 0x2e31559. The two calls through
  0x64df700 bind to 0x1689750, consistent with str Debug.
* Tag 34 at 0x2e30ec0 uses a four-byte, alignment-one node_ip field
  with method 0x2e220e0. The rebuilt NodeIp formatter references `Ip`.
  Tag 45 reaches 0x2e315c0 for CertifiedRoundsOutOfOrder.

## Implementation and comparison

[build.sh](build.sh) checks the hash of the repository's MIT
[startup probe](../RE-012-node115-gossip-error-ownership/error.rs)
and adapts only a scratch copy. The named Hardfork and BlockTcQcRound
fields follow [the serializer evidence](../RE-001-node115-consensus-error-fields/).
The IP and address hypotheses follow the [Debug newtypes](../RE-008-node115-consensus-staking-debug-byte-matches/)
and [validator comparisons](../RE-008-node115-consensus-staking-logic-byte-matches/).
[driver.rs](driver.rs) delegates RPC text to str. [accounts.rs](accounts.rs)
isolates the address wrappers in a separate rlib. Its inner hexadecimal
Display implementation is a stand-in. No original crate graph is claimed.

Two complete ThinLTO builds produce the same STT_FUNC, operands, data,
jump table, frame records and helper comparisons. [bodies.bin](bodies.bin)
contains the unmodified method section. [census.json](census.json)
records 3,368/3,967 equal raw bytes, zero raw-equal bodies and
3,367/3,367 equal bytes outside 150 four-byte RELA fields. Each has
addend -4. [sites.tsv](sites.tsv) pins the observed operand offsets
and target VAs. [census.py](census.py) checks those against decoded
instructions and the actual PC32, PLT32 and GOTPCREL relocations.
Placing destination minus field VA minus four reproduces all 3,967
bytes. This uses the observed link layout. It checks all 90 literal
uses, 17 referenced vtable images and all 20 of their dynamic slots.
The two GOT destinations include DebugStruct::field at 0x167d950.
CIE and CFI agree excluding frame links, relocated PC and trailing
CFI zeros. There is no LSDA.

Truncation, extension and 3,967 individual low-bit flips fail exact
placed comparison. Plain String RPC payloads produce 3,969 bytes.
Interchanging QcNoQuorum and TcNoQuorum preserves both the object body
and table. The literal check detects both substitutions at method
offsets +0x603 and +0x7ef.

## Supplemental closure and limits

The same builds reproduce all 23 distinct helper extents selected by
direct calls, GOT and vtable slots. These include the pretty-print
adapter, String drop, address, round, IP and hash formatters. Across
5,625 bytes, all 5,153 positions outside 118 nested four-byte fields
agree. The log gives both hashes and all nested endpoints. The verifier
checks literal data, direct and GOT target FDE starts, and common symbol
bindings. Two integer reference symbols reach 0x24a6610. Their object
bytes and relocation lists agree. This is consistent with folding,
without establishing which linker optimization ran. No helper or copy
receives additional credit.

Nested placements remain per site. The same Hardfork field data
symbols reach distinct copies, including 0x643b4a0 and 0x6452800.
Deeper vtables, helper unwind records, the dynamic output writer,
source field types and runtime integration remain open. A second byte dispatch at 0x25fbb90 uses table 0x5f0c44. For each of
its 46 entries, the first RIP-relative LEA in linear order addresses
the same name bytes as the corresponding Debug entry. This tests only
the name prefix at the expected length. It does not follow branches,
verify the length argument or establish full serializer equivalence.
Next compare its 10,646 bytes against a compiled serde_json writer.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12,
pyelftools, Capstone and Rust 1.95.0. The build uses the existing
locked offline allocator dependencies, O3, checked overflow, PIE,
16 final codegen units, ThinLTO and saved objects. Nothing built or
captured is executed. Scratch output stays under work/.

```sh
p=research/work-items/RE-008-node115-error-debug
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/accounts.rs" "$p/driver.rs"
bash "$p/build.sh" >work/error-debug.log
cmp "$p/offline.log" work/error-debug.log
objdump -d -Mintel --start-address=0x2e30d40 --stop-address=0x2e31cbf artifacts/node/115/hl-node
```
