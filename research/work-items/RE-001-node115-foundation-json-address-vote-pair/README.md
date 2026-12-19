# RE-001 #3906 · What distinguishes the address vote JSON tuple?

Foundation / vendored serde_json. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. One complete .text FDE at [0x3f5ab20,0x3f5aff4),
ELF VAs. Only this seed is proposed for registration.

## Observations

Dispatcher 0x3c7fe70 reaches 0x37719e0 and 0x373bfb0. The former
calls the tuple seed at 0x3771a8f. The seed calls the key reader
0x3fd1e90 and value reader 0x4101a40. The latter visitor calls
0x3f4a300 at 0x373c0a7, reaching the same value reader at 0x3f4a397.
Both branches collect with 0x3cbe8d0. [offline.log](offline.log)
records the call sites and raw bytes.

The probe adapts the MIT [tuple reader](../RE-001-node115-foundation-json-book-pairs/delayed)
with family_b's UniqueKeyState<(), Address, NoVoter, Time> and the
prior row_reads chrono wrapper. Holding that value fixed and changing
only the key yields the following complete next_element_seed lengths.

| Key model | With auxiliary I/O reader | Without |
|---|---:|---:|
| H160 | 1210 | 1173 |
| Address | 1236 | 1199 |
| User | 1236 | 1199 |
| CValidator | 1236 | 1199 |

The three wrapped models have identical instruction bytes and agree
with the target outside all 33 four-byte fields. Each Expected table
agrees with 0x647bb30, including the +24 method 0x38db600 and
"a tuple of size 2" at 0x7a0390. Address is a representative.
The specific wrapper remains unknown. No additional credit for
the other models.

The 189-byte map helper also qualifies (174 raw). Its operand +0x98
and the seed's +0x2ae name one local UniqueKeyState reader. The two
Result cleanup calls reach 0x3f36080 (175/200 raw). Its tree, ring
and I/O edges reach 0x3931db0, 0x458e100 and 0x3f38b20 and reference
the same local symbols as the parent. All three helpers qualify.

## Comparison and limits

Two independent builds agree on the 16 local post-ThinLTO objects.
One matched STT_FUNC, 1109/1236 raw, 1104/1104 outside PC32, PLT32
and GOTPCREL fields with addend -4. [census.json](census.json)
contains the hashes, offsets, destinations and exception bytes.
Replay checks CFI excluding personality, CIE reference, initial PC
and LSDA pointer and separately checks the personality slot and LSDA.
It rejects a one-byte shift and opcode mutation and checks that every
masked displacement mutation changes the destination list.

The caller misses at 552/553 bytes, the nested reader at 3265/3114
and peek_error at 207/102. The read.rs location differs at 597 versus
570, column 9. Source identity, recursive helper equality, path data,
linkage and full component identity remain unresolved. No gate change.
Next isolate the missing byte in the sequence visitor's growth call.

## Reproduce

From repository root with new output directories. Linux x86-64,
rustc 1.95.0, ThinLTO, opt-level 3, 16 units, overflow checks, v0
symbols. Python 3.12 with assertions, pyelftools, Capstone 5 and GNU
c++filt. Static only. The locked offline builds supply the dependencies.

```bash
delay=research/work-items/RE-001-node115-foundation-json-delayed-action-rows
r=research/work-items/RE-001-node115-foundation-json-address-vote-pair
for i in a b; do
  bash "$delay/build.sh" work/delay74$i
  bash "$r/build.sh" work/adr74$i work/delay74$i
done
bash "$r/build.sh" work/adr74c work/delay74a control
python3 -B "$r/rebuild.py" work/adr74{a,b,c} >work/addr74.log
cmp "$r/offline.log" work/addr74.log
(cd "$r" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$r" --verify
```

Capture uses rebuild.py --write, census.py --register and make catalogue.
