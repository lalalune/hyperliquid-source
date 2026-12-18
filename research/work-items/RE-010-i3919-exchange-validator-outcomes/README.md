# RE-010 #3919 | Who else clones the exchange vote outcome vectors?

Linux x86-64 artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 01571e6f72 and the MIT types from c89ae097a0. Static analysis,
ELF virtual addresses, exclusive ends. No gate request.

## Evidence

The [exchange vote packet](../RE-010-i3919-exchange-vote-outcomes/README.md)
found an additional caller of all three vector clones. The function at
0x2337c00..0x2338756 is the derived ValidatorL1VoteAction clone with
OutcomeDeployOperation inlined. This identifies the previously open
[collector call](../RE-012-i3921-info-api-ownership-vote-tree-next/README.md)
at 0x2360ee3. Scanning .text for E8/E9 displacements finds four E8 sites,
0x2348b0a and 0x2348ccd in 0x23489f0..0x2348e17 and 0x2360ee3 and
0x2361213 in 0x2360db0..0x23614a0. census.json includes caller bytes
and actual unwind rows. This scan does not exclude indirect edges.

The same exchange consumer links both probes. At 0x2bef004 within
0x2beecd0..0x2bef496 it calls the collector containing the first two
validator clone calls. At 0x2bef021 the returned count is multiplied by
176 to compute the end pointer. For each row the code separates the
first word from the remaining 168 bytes. Its switch at 0x60a504 shares
slots 1 and 6 and sends slot 5 to 0x2bef239. There 0x2bef246 calls
0x2ce2ce0 with the row at RSP+312 as source and RSP+112 as destination.
The result goes to 0x2913750 at 0x2bef33a. This establishes a second
use of the global vote payload clone. The consumer is still unmatched.

* The first seven-way switch at 0x5ea7f8 uses the first word. Unsigned
  values through 0x800000000000000c select slot 5. Above that threshold
  the index starts at zero. Arms 1 and 6 copy the entire 176 bytes.
* Slot 5 enters 0x2337d62. The inner switch at 0x5ea814 selects 8
  for a nonnegative word and XORs the high bit off negative words.
  Its 13 offsets resolve from the second table base. Both PC32 fields
  refer to the same object section with addends -4 and +24. All 20
  entries reproduce from the .rela.rodata section.
* Inner slots 0 and 5 call 0x233be70 at 0x2337d90 and 0x23383cf.
  The 104-byte argument copies four owned strings and the final word
  at +96. Slot 5 additionally preserves the word from RSI+112.
* Slots 7 and 8 call the 152-byte template clone at 0x23381da and
  0x23384a0. The latter advances by 152 and calls 0x2322820 at
  0x23384b4. Inside this vector clone, 0x2322891 calls the very same
  template clone. Slots 1 and 10 reach 0x23220c0 and 0x2323090.
  Slot 12 has the same empty path and 22-byte stride as the global vote.

## Implementation and comparison

build.sh uses the prior rows.rs slice invariant and its inferred row
types. It retains only the validator vote consumers and takes function
pointers to the three vector clones. Without those pointers rustc passes
two vector fields separately and emits 2,908 bytes. Keeping the references
preserves the by-address ABI in the 2,902-byte version. The generic type
names and Option<bool> stand-in have the same limitations as the preceding
packet. No captured executable or probe is run.

| ELF VA | Role | Raw equal | Outside fields | Placed | FDE / LSDA |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x2337c00..0x2338756 | Validator vote | 2672 | 2658/2658 | 2902 | 108 / 172 |
| 0x2331270..0x23316ba | Template | 989 | 986/986 | 1098 | 84 / 60 |
| 0x233be70..0x233c071 | OutcomeArgs | 437 | 437/437 | 513 | 84 / 32 |

Three new relocation-qualified action-wire functions (4,513 bytes),
zero raw-equal. The twin search over all equal-length FDEs finds no other
validator match. 0x510cde0 and 0x5130b00 are uncounted controls with
different calls. The three vector functions are also uncounted. Their
1,450 bytes reproduce in the same object, including the actual symbol
edges from the new functions and back to Template. No incremental
first-party exchange credit.

The checker reuses the prior object reader, symbol, slot and unwind
checks. Each PC32, PLT32 and GOTPCREL field is four bytes. All six
bodies compare in full after placement. The 32-byte CIEs, FDEs and
exception tables agree, including the nested cleanup sites. The checker
rejects a one-bit change at each byte, wrong symbols and changed addends
at every field, truncation and extension. Two clean probe builds agree.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3 and pyelftools 0.33. The script uses the locked offline
allocator, opt-level 3, checked overflow, three codegen units and ThinLTO.

```sh
D=research/work-items/RE-010-i3919-exchange-validator-outcomes
(cd "$D" && sha256sum -c MANIFEST.sha256)
t=$(mktemp -d work/validator.XXXXXXXX)
bash "$D/build.sh" "$t/first"
bash "$D/build.sh" "$t/second"
python3 -B "$D/census.py" "$t/first" "$t/second" >"$t/replay"
cmp "$t/replay" "$D/offline.log"
objdump -d -Mintel --start-address=0x2beecd0 --stop-address=0x2bef496 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2337c00 --stop-address=0x2338756 artifacts/node/115/hl-node
```

## Limits

For 16 additional direct callees resolved from the compiled symbols,
14 compare outside their own relocation fields. Their operand destinations
are observations only. Thirteen of those match the placed frames.
At 0x245bab0 the 88-byte FDE differs from 84 in its length and four
trailing zero bytes. At 0x233bca0 the 456-byte body has 12 non-field
differences, confined to two ten-byte load/store pairs. At 0x233bd86
the target copies the word at RSP+48 to RSP+24 before copying 16 bytes
from RSP+32 to RSP+8. The object reverses the order of those pairs.
The checker pins that discrepancy without masking it. A separate
[earlier probe](../RE-009-node115-abci-template-instance-clone/README.md)
matches this helper in isolation. The deque clone at 0x24f3f90 spans 924 versus 1,353 bytes.
The raw helper objects, fields and discrepancies are retained in census.json.
No helper registration. The outer consumers, transitive calls, data and
vtable placement and integrated ELF remain open. Next compare the collector
at 0x23489f0 with both 176-byte clones kept out of line.
