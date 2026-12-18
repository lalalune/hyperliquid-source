# RE-005 #3912 · Buffered words in VoteGlobalAction

Component action-wire, dependency vendored-crates. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. Static only. Which vote fields share a buffered
Unvalidated u64 writer, and how do they pass the value?

## Observations

ELF VAs, end exclusive. Each row is one full .text FDE. The last row has
two MessagePack callers and is counted once.

| FDE | Range | serde field writer | Raw equal | Equal outside RELA |
|---|---|---|---|---|
| 0x12b42b8 | 0x45a7a30–0x45a7b4d | Struct, variable key length | 251/285 | 249/249 |
| 0x12b6e64 | 0x467ded0–0x467dfe5 | Struct variant, pretty JSON | 243/277 | 241/241 |
| 0x12b6c04 | 0x467d2b0–0x467d3de | Struct variant, MessagePack | 268/302 | 266/266 |

The dispatcher identifications follow RE-005-i3912-vote-global-n. In the
three payloads the gg and tt blocks load the two-byte name, push two
fields and length two and call the struct variant method. gg writes i
then s. tt writes d then r. The pretty tt success edge jumps from
0x46bddc9 to 0x46befa7. census.json retains the blocks and field sites.

| Payload | gg.s call, word at +8 | tt.r call, word at +32 |
|---|---|---|
| Pretty 0x46bd4e0 | 0x46bea4e | 0x46befb7 |
| Named 0x46c3d40 | 0x46c5a7e | 0x46c496b |
| Owned 0x46bae40 | 0x46bcb7e | 0x46bba6b |

The pretty F block calls 0x4675050 at 0x46be53e. Inside that tuple
writer, GasAuctionChangeParams.m passes a word from +32, key length
one and a call at 0x4675422. The RawMarginTier block in 0x459f900
passes the first word and the ten-byte key lowerBound at 0x459fa74.
Both call 0x45a7a30. The word arrives in rcx for this variable-key
writer and the MessagePack writer, and rdx for the pretty variant.

All three allocate 64 bytes, store tag 4 and the word at +8 inside
the box, and emit tag 19 with the 11 bytes Unvalidated around it.
The store of 11 to the box at +16 is observed code generation, with
no inferred wire meaning. Unequal length and capacity skip growth.
The destination index multiplies by five then shifts four bits for
an 80-byte stride. Cleanup calls 0x46ecd10. No vtable calls observed.

## Interpretation and controls

The independently compiled field type Unvalidated<u64> explains these
sites. In particular the bare lower_bound in the shared vote_global.rs
omits the wrapper seen in buffered Content. The shared crate stays
unchanged pending wider validation. This establishes neither decoder
acceptance nor a difference in flattened JSON output.

driver.rs uses the shared Unvalidated and the F field model from
RE-010-node115-gas-auction-change. Probe and More provide extra callers.
The u8 max_leverage is a layout stand-in outside the selected bodies.
The probe isolates field instantiations and does not reconstruct a
complete vote enum. build.sh uses the existing locked harness and a
scratch serde 1.0.229 copy with outlined methods and additional vector
push callers. The driver uses rustc 1.95.0, opt-level 1, one codegen
unit, checked overflow, ThinLTO and LLVM argument promotion. Without
argument promotion the two JSON extents still agree in length but
load through pointers. Nine and eight bytes respectively differ
outside RELA. See offline.log for compiler output and offsets.

Two clean builds agree on bodies.bin and census.json. Each body masks
nine object RELA fields, four bytes each, addend -4, types PC32,
PLT32 and GOTPCREL. Both object and linked bytes pass. The replay
checks the literal, resolves slots and the unwind PLT import, flips
one bit at every byte and rejects short and extended bodies. Masked
flips change the resolved address. CIE and FDE bytes agree excluding
personality displacement, CIE distance, initial PC and LSDA pointer.
All 37 LSDA bytes per writer agree.

## Remaining gaps

The personality is 1439 bytes in #115 and 1424 in the build. Allocation
is 194 versus 178, growth 100 versus 94 and Content drop 1005 versus
1079. Allocation error and cleanup panic match off relocations.
No helper, caller, final placement, first-party or gate credit.
Next isolate the extra copies in 0x4675050 and check the nested
MaxLeverage and Unvalidated calls in 0x459f900.

## Replay

From the repository root on Linux x86-64 with cached locked dependencies.
The comparison uses the ELF reader from RE-005-i3912-tagged-order-arms
and adapts the field checks from RE-005-i3912-vote-global-n. Use fresh
directories for the two builds. Omit --write to compare existing evidence.

```sh
d=research/work-items/RE-005-i3912-vote-buffered-words
bash "$d/build.sh" work/l73/a
bash "$d/build.sh" work/l73/b
python3 -B "$d/census.py" --builds work/l73/a work/l73/b --write
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial registration uses `python3 -B "$d/register.py"` then `make catalogue`.
