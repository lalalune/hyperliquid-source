# RE-004 #3908 row limit in the asset mark pass

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assets lead in [held.tsv](../RE-001-node115-l1-margin-closure/held.tsv),
base d5b0cb6e8f. Can the mark pass validate a sequence of 32-byte rows
and unwind a partially collected prefix using the observed local
destructors and allocation helpers?

## Evidence

The [quantity mark pass](../RE-004-quantity-mark-pass-115/callees.tsv)
reaches 0x2c509b0. At 0x2c511a4 this sink tests a count, skips zero,
forms an end pointer with stride 32 and initializes a u16 at stack+16
to 418. The three iterator words are start, end and that slot's address.
The call at 0x2c511f8 reaches the complete FDE [0x2378490,0x2378622).
At 0x2c51207 the caller reads the slot and branches on a non-418 result.
The successful vector travels to the call through slot 0x64e7cb8
(RELATIVE to 0x4527c00).
All addresses here are ELF VAs.

Both 0x23784b1 and 0x2378555 compare the unsigned word at row+24
with 10,001. The first uses jb for acceptance, the second jae for
rejection. The first success allocates four pointers. Subsequent
successes append in input order and reserve one more pointer when full.
The callee stops at the first failure and returns the prefix (capacity
zero, pointer eight, length zero for empty or first failure).
At 0x23784c6 and 0x2378592 it drops the old slot unless its tag is 418,
then writes 344 and copies the row address to +8. The two exceptional
drop paths also write these fields. The later failure and reserve
landing pads converge on a sized free if capacity is nonzero.

## Comparison

The independent [Rust probe](rows.rs) uses a fallible slice mapping,
a Result collector and the MIT [RE-005 error model](../RE-005-node115-error-drop-glue/README.md).
The first variant carries the size and alignment with six u128s.
Tag 344 has no payload in this probe. The +8 write still occurs.
That store alone cannot establish a live pointer in the error.
The out-of-line destructor is a transparent wrapper around the model
with a single explicit drop. Direct use of the model in a scratch
build outlined try_fold and yielded 363 bytes for the collector.
The real type names and non-owning variants remain unknown.

| Whole FDE | Raw equal | Relocations | Role |
| --- | ---: | ---: | --- |
| 0x2378490 | 372/402 | 8 | collector |
| 0x231e050 | 130/142 | 3 | reserve |
| 0x231dc90 | 217/233 | 4 | grow |
| 0x29ec3c0 | 449/488 | 12 | error drop |
| 0x29ef330 | 362/388 | 8 | nested drop |
| 0x29eca70 | 189/209 | 5 | IO drop |
| 0x29f1c10 | 210/226 | 4 | nested tag drop |

All 2,088 bytes agree after placing the 44 emitted four-byte PC32,
PLT32 and GOTPCREL fields as S+A-P. [census.json](census.json)
records field locations, addends, symbols, destinations and hashes.
[bodies.bin](bodies.bin) holds the unplaced sections. The verifier
uses the [RE-012 reader](../RE-012-info-error-cleanup-115/census.py)
for 225 additional jump table relocations and the unwind PLT.
It checks six RELATIVE allocator/error slots. CFI programs agree after
removing trailing zero padding. LSDA headers and call-site bytes agree,
with no action records referenced. The collector's three nonzero pad
offsets are 347, 365 and 332. The verifier checks every placement with
a +1 address error and rejects one-bit edits at each byte of the placed
sections and one-byte shifts. The independently compiled >= control
changes only +0x25 and +0xc9, rejecting exactly the boundary 10,000
in addition to the original rejections.

The only other masked FDE match, [0x5b9ebf0](../RE-001-node115-bounded-row-collect/README.md),
is already registered under rust-alloc. It calls 0x5630000 (842 bytes)
and 0x5963a10. Here the connected build reproduces the different
488-byte drop and its data tables as well as both growth stages.
No duplicate window, ownership reassignment or gate change.

## Reproduce

Run from repository root with rustc 1.95.0, LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and the RE-005 locked dependencies
available offline. The script builds those dependencies once, compiles
two four-unit ThinLTO probes plus the changed-bound control and runs
only the independent Rust tests. See [offline.log](offline.log) for
stdout. Use --generate on the replay script only to regenerate evidence.

```sh
p=research/work-items/RE-004-node115-asset-row-limit
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x2378490 --stop-address=0x2378622 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2c509b0 --stop-address=0x2c51aa8 artifacts/node/115/hl-node
```

CIE and personality placement, dynamic vtables, allocator internals,
whole-sink identity and the source build graph remain open. Next trace
the consumer through 0x64e7cb8 to identify the first three row words.
