# RE-005 #3912 JSON variants of VoteGlobalAction and Hip3DeployAction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which Serde writers fifteen calls below reach. The callers are
action-wire. The fourteen distinct callees are library instances, allocated to foundation
under vendored-crates. No first-party bytes or acceptance gates are claimed.

## Reproduce

From the repository root at source baseline `98d620e7ae`, with this packet,
Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU nm 2.42,
Python 3.12.3 pyelftools 0.33 and Capstone 5.0.7, use a fresh work directory.

```sh
d=research/work-items/RE-005-i3912-pretty-vote-variants
sha256sum artifacts/node/115/hl-node
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/hip15
bash "$d/build.sh" work/checked15 vector
python3 -B "$d/census.py" work/hip15/first work/hip15/second --vector work/checked15/first >work/replay15.log
diff -u "$d/offline.log" work/replay15.log
```

The independently authored RE-010-alt-action-serializers harness and its
Cargo.lock supply the graph, including serde 1.0.229 and serde_json 1.0.154.
In the scratch harness only, instantiate compact JSON directly in the binary
crate beside pretty JSON. This changes what ThinLTO can share.
In the map build, also use the seven UnvalidatedMap field types from
the RE-010 decoder (see RE-010-alt-action-deserializers, 0x286e6e0).
The vector control retains the serializer crate's UnvalidatedVec pairs.
Both models use the same locked dependencies. Compile with
16 dependency units and 3 final crate units, overflow checks on. Keep the
ELF objects. Neither the harness nor the captured node is run. To regenerate,
append `--write` to the Python command. Use `--register` separately to install
the delta through register_census_delta in dep-vendored-crates-06, then run
`make catalogue`, `python3 tools/byte_window_overlaps.py` and
`make verify catalogue-check`.

## Evidence

Virtual addresses below use the original ELF coordinates. Two compiled
VoteGlobalAction serializers agree with the 11,776-byte caller at
`0x53bf840` outside object fields, including the switch and referenced
strings checked separately. Following PLT32 symbols at these exact call
sites distinguishes them. One caller gives zero matches and the other
gives twelve. For Hip3DeployAction at 0x519d650, the same test gives zero
and two. For the compact caller at 0x519c740, one candidate matches the fee writer and the other misses. With vectors of pairs the three Hip3 symbols are
872 bytes each in one specialization and 572 each in its sibling.
With maps the pretty writers span 1,071 bytes and the compact writer spans 754. All fixed bytes agree at these three sites.
No caller credit is taken. Each selected function has its own
compiled symbol. The table identifies the last variant literal before the
call, its inferred harness payload and the outlined payload call if present.

| Call VA | Key | Callee VA | Size | Model | Payload destination |
|---|---|---|---:|---|---|
| 0x53bf893 | a | 0x512b0b0 | 1020 | Title | inline |
| 0x53bf8cf | qqq | 0x512d500 | 978 | optional Window | 0x53af860 |
| 0x53bfe08 | iii | 0x512f730 | 1071 | map of PerpCoin to optional Text | 0x501f1d0 |
| 0x53c0bcc | n | 0x5122c80 | 1071 | map of Text to bool | 0x501dbb0 |
| 0x53c0d0f | c | 0x512bca0 | 1071 | map of Text to u64 | 0x5038470 |
| 0x53c0dde | h | 0x51257b0 | 1071 | map of Text to u32 | 0x5019480 |
| 0x53c0f47 | s | 0x5125be0 | 1071 | map of Address to bool | 0x5023840 |
| 0x53c0f83 | YY | 0x51228b0 | 962 | optional ValidatorL1VoteAction | 0x50cc490 |
| 0x53c1351 | j | 0x5130380 | 1071 | map of Text to u8 | 0x504a4a0 |
| 0x53c1df4 | cc | 0x5124dd0 | 969 | u64 | 0x50fc010 |
| 0x53c1e5e | EE | 0x5129570 | 1037 | bool | inline |
| 0x53c1f93 | ZZ | 0x51249d0 | 1020 | Text | inline |
| 0x519dad8 | setMarginModes | 0x5128780 | 1071 | map of Coin to MarginMode | 0x503fdb0 |
| 0x519e155 | setMarginTableIds | 0x51257b0 | 1071 | map of Coin to wrapped MarginTableId | 0x5019480 |
| 0x519d20e | setDeployerFees | 0x512da40 | 754 | map of Coin to Hip3DeployerFee | 0x5013810 |

The second Hip3 edge shares its target with key h. Its own object and
operand chain are checked separately and contribute no extra window.

Inferred operation from serde/src/private/ser.rs and the call operands is
TaggedSerializer::serialize_newtype_variant. It creates a two-entry map,
writes the outer tag and variant name, then the inner variant and value,
then closes the map. For example, at 0x51257b0 the first key call is at
+118, the escaped string writer at +224 and the second key at +273.
The payload call is at +531. The caller supplies the key, so the body
alone cannot establish the tag or the original Rust type.

## Implementation and comparison

`bodies.bin` concatenates untouched STT_FUNC bytes in table order, omitting the duplicate.
`census.json` records the exact extents, masks, hashes, CIE and CFI
instructions, per-field source symbols or data and observed destination VAs.
For display only, R.short strips path-dependent Rust hash and LLVM promotion suffixes. Full symbols drive lookup and selection.
Both builds reproduce the records. Each linked symbol spans a complete FDE
with matching CIE and frame instructions and no LSDA. The only excluded
bytes are 281 four-byte object relocations of types PC32, PLT32 or
GOTPCREL with addend -4. The comparator also checks the memcpy dynamic
import, panic slots, the unreachable literal, and serde_json/src/ser.rs
locations at 641/42, 664/42, 2022/9 and 2032/9. The path prefixes differ.
No vtable operand was observed in this set.

Raw equality holds for 13,234 of 14,237 bytes. All 13,113 fixed bytes
agree. Zero whole functions match raw, fourteen qualify outside relocations.
Fourteen target hashes correspond to nine distinct unlinked body hashes.
The five repeated bodies get no extra type inference. The 14 separate
FDEs each count once. The verifier rejects truncation, extension and a
one-bit change at each byte, including displacement changes against the
recorded destinations. This mutation check uses measured destinations
and does not predict link placement.

## Results and limitations

The same build matches the key, escape, reserve, three panic, Window
and itoa helper bodies outside their own relocation fields. Seven pretty JSON
collect_seq targets differ from this build. Two match in size
but differ outside relocation fields.
The verifier separately rechecks six RE-002-i3929-pair-store-json-seq
instances and one RE-002-i3929-json-collect-seq-p10 instance against
the actual call destinations. Those packets use layout stand-ins.
The pretty YY nested call at 0x50cc490 has a 4,267-byte candidate
versus 5,402 bytes in the node. The compact YY control at 0x53b16f3 reaches 0x512a040.
Neither object candidate fits that 3,846-byte extent (654 and 962).
No comparison credit for either nested miss.

The fee variant calls serialize_entry at +88 and collect_seq at +461.
The former is 522 bytes here versus 524 at 0x509a2b0. The comparator
rechecks the complete unplaced RE-002-node115-thinlto-wave4-census
instance for that target. Its generic argument identity remains open.
The latter is 1,573 versus 1,585 bytes at 0x5013810. Capstone finds 21
calls across that complete target FDE. In order, their destinations all
match the corresponding compiled callees outside each callee's own
relocation fields. These include three tree iterator steps to 0x51382d0,
two escape calls to 0x50a3510, two fee writes to 0x519a2b0 and fourteen
reserves to 0x5963a10. At the fee writer the string references at +58 and
+99 resolve to `scale` and `growthMode` in both builds and the node.
This supports the map interpretation. Neither the collector nor any
of these nested functions receives new credit. Full transitive calls, data placement,
runtime behavior and whole-component identity remain open. Next check
the two equal-size collect_seq misses at 0x501dbb0 and 0x5038470
through their in-lane callers. Neither helper earns new credit here.
