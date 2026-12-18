# RE-001 #3929 • TWAP triggers and orders in pretty JSON

Orderbook, Linux x86-64 node #115, ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2de79fe31a. Do the four unassigned 595-byte writers and their
656-byte callers match the MessagePack trigger layout in the MIT
[RE-006 harness](../RE-006-node115-orderbook-twap-writers/README.md)?

## Reproduce

From the repository root with an unused two-level work directory, Linux
x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. Static only. Neither target nor probe executable runs.

```sh
p=research/work-items/RE-001-node115-residual-twap-json
bash "$p/build.sh" work/json12
bash "$p/orders.sh" work/json12
bash "$p/slices.sh" work/json12
bash "$p/states.sh" work/json12
python3 "$p/check.py" work/json12
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--register` to the Python command to replay the fp-orderbook
shard update, then run `make catalogue`. The original Cargo.lock and
release profile are used offline (optimization 3, overflow checks, ThinLTO,
16 CGUs). The copied harness instantiates serde_json::to_vec_pretty,
retains just one order market at a time and also instantiates Vec<u64>
reserve to retain alignment and size arguments. The trigger build script records
the metadata and inline threshold (125). These are probe choices.
With the reserve root and default inlining, the inner writer was 667 bytes.
Without the reserve root, threshold 125 gave 535 bytes and omitted size and
alignment arguments at four calls. No dependency sources were edited.

The order builds start from those same copied harnesses. orders.sh
replaces only the TwapOrder definition and derives with order.rs, adds
an EventTime root and uses default inlining. Deriving all four fields
gave a 759-byte writer with T inlined. The independent implementation
uses SerializeStruct and a non-inlined timestamp field. EventTime
supplies a variable key to preserve the pointer and length ABI.
The two probe families vary inlining independently.

The borrowed slice build repeats both paths with an independent Cargo
target per pass. Its root serializes a borrowed slice of pairs instead
of an owned Vec. The choice is a probe for distinct caller contexts.
It does not identify which collection the original caller used. All eight
symbols must be distinct, including across groups. The two sets each
contain two machine-code shapes before linking. We count only distinct
target FDEs, once each.

## Evidence

All coordinates are ELF VAs. Each interval is a complete .eh_frame FDE,
with no LSDA and an empty attribution in the S3 ledger. The .text file
offset is VA minus 0x1000. The table gives two successive direct calls.

| Sequence call | Order writer | Trigger call | Trigger interval | Spec call destination |
| --- | --- | --- | --- | --- |
| 0x462d14d | 0x38c9dd0 | 0x38c9efa | [0x38c8840,0x38c8a93) | 0x38ca540 |
| 0x4612c4d | 0x38c8d00 | 0x38c8e2a | [0x38c8aa0,0x38c8cf3) | 0x38ca280 |
| 0x252133d | 0x2d2b240 | 0x2d2b36a | [0x2d29d10,0x2d29f63) | 0x2d2ba60 |
| 0x2557d0d | 0x2d2a970 | 0x2d2aa9a | [0x2d29f70,0x2d2a1c3) | 0x2d2b7f0 |

The first two 656-byte callers use u, t, s, T in order. They pass the address
at +0x40 to 0x3ee7590 with a 42-byte output buffer and length 20,
the base pointer to the trigger, +0x10 to the spec and +0x38 for T.
The trigger tests the byte at +8 before calling 0x4649840 on key a
(0x7a045e). The false branch skips a. Both paths reach the p field at
0x7a0641 via 0x464a3c0 with the base address, barring errors. This helper
loads the first word for decimal conversion at 0x3d169d0. The formatter
uses serde_json/src/ser.rs Locations 2022:9 and 2032:9 on checked
indentation changes. Source and target path prefixes differ.

The other two callers have the same four keys at 0x6168cc, 0x6168cd,
0x616834 and 0x616c4a. They call the 20-byte hex writer at 0x2630fd0.
The trigger uses a at 0x6168d1 with 0x25a2440 and p at 0x6169c9 with
0x258e760. The spec calls at +0xd4 lead through 0x2590000 and 0x25b0f10
to decimal writers 0x243c060 and 0x2e06970 backed by decimal pairs at
0x5ee1da and 0x616eed. The 613-byte specs differ from the 696-byte
specs in the first group. No cross-group helper identity is assumed.

## Comparison and limits

The evidence supports TwapInner<M> with a default-skipped boolean and a
u64 price newtype. Names and market assignment are inferred. Either market
can generate either body. Each of two clean builds per market produced
the same unlinked section and RELAs. Separate market roots give different
symbols and equal source bodies. Within a group the two trigger writers
have identical resolved destinations. Each
disjoint target counts once. comparison.json retains the original hashes,
call bytes, CFI, symbol bindings, mismatches and controls. bodies.bin
holds all eight compiler sections.

In the first group each trigger writer has 545/595 raw-equal bytes and 539/539 equal outside 14
four-byte PC32, PLT32 or GOTPCREL fields (addend −4). Both qualify, zero
raw bodies. The checker verifies all destinations, dynamic slots, field
names and Location coordinates. It rejects truncation, swapping placed
bodies and a flipped bit at each byte. CFI matches except for the CIE
pointer and start displacement. The boolean entry helper also matches
263/263 outside RELAs. It receives no additional credit.

The p entry helper is 142 bytes versus 252, and the trigger probes yield
334-byte order writers versus 656. Each independent order build matches
584/656 raw bytes and 572/572 outside 21 four-byte relocations of the same
kinds. The 0x38c8d00 source FDE has four extra trailing DW_CFA_nop bytes
and a corresponding length difference. Its CFI instructions otherwise
agree after the two placement fields. Both FDEs are retained in full.
Across these four windows 2,258/2,502 bytes agree raw, 2,222/2,222 outside
70 RELAs. No helper windows or padding are credited.

The two order sections agree in bytes and differ in destination only for
the trigger and spec calls. At spec offset +0x114 the asset writers
0x4504e20 and 0x37be790 use distinct 200-byte tables at 0x7d3cd3 and
0x7a1643, both containing decimal pairs 00 through 99. Neither table
distinguishes the market. We associate the order probes with the same
market hypotheses as the trigger probes. The out-of-line T writer calls
0x4648c20 in the target. The adapter itself has 273 bytes versus 258.
The spec has 872 versus 696, and the trigger in these builds has 667
versus 595. The key, hex and end helpers qualify respectively at 480/480,
232/232 and 306/306 outside their own relocations.

In the second group the trigger and order raw counts are 539/595 and
575/656 respectively per market. The same unmasked counts, CFI checks
and helper controls pass. The price entry for the Perp probe has an ELF
alias recorded against its complete compiler section. The order probes
produce 872-byte specs against 613 and 273-byte T helpers against 258 at
0x2590810. The smaller-trigger builds still produce 334-byte orders.
Across the eight FDEs 4,486/5,004 bytes agree raw, 4,444/4,444 outside
140 RELAs. All eight qualify, zero raw bodies. Each market and group
uses its own recorded STT_FUNC, helper bindings and negative controls.

Exact types, transitive helpers, data and unwind placement and whole-ELF
identity remain open. No gate change. Next reproduce the 258-byte T entry
with the decimal writer at 0x46ef580.

## State writers sharing the same specification callees

The same packet also measures two separate state writers on the first
group of spec calls. The preceding counts exclude these two. states.sh
reuses the copied MIT harness and changes the state root to the generic
JSON writer in state.rs. Field names are observed, Rust names inferred.

| Direct call | State FDE | Spec | E path | Raw equal | Outside RELA |
| --- | --- | --- | --- | --- | --- |
| 0x460625d | [0x38c6a20,0x38c6d55) | 0x38ca540 | 0x39182f0 | 729/821 | 713/713 |
| 0x46050fd | [0x38c6fc0,0x38c7308) | 0x38ca280 | 0x4649110 | 744/840 | 728/728 |

Each writes u from +0x54, s at the base, t from +0x28, n from +0x48,
e from +0x30, E from +0x38 and S from +0x40. In the shorter body
0x39182f0 loads E at 0x7a0456 and jumps to 0x4649110. In the longer
body the caller passes E directly. The compiler probe retains field
function pointers to keep borrowed arguments, distinguishes Map and
RawValue in the S adapter and uses the same dispatch for the variable
E case. Its u64 at +0x28 does not distinguish usize on this ABI.
With the functions internalized the compiler passed values instead
of references (818 and 837 bytes). Writing the two variable field
dispatches directly in the state writer gave 840 bytes but two unmasked
differences in the comparison and branch on the Compound discriminant.

Both state writers have equal CFI outside placement fields, no LSDA and
the same mutation and short-input checks. The key, hex and finish controls
qualify outside relocations. The spec, t/S, n, e and fixed E helpers
measure 872/696, 273/258, 306/323, 264/251 and 193/55 source/target
bytes. In the longer build LLVM aliases the e and E adapters at one
264-byte section. The target calls distinct 251- and 252-byte helpers.
This is a helper gap. No such alias receives byte credit.

All ten measured FDEs total 6,665 bytes, 5,959 raw-equal and 5,885/5,885
equal outside 195 relocation fields. Zero raw bodies. No component gate
changes. Next resolve the distinct e and E numeric helper bindings.
