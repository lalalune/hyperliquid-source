# RE-001 #3906 · L1Map vector entries and demotion collectors

Foundation with two rust-alloc collectors. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 7abdf5971d. Four complete FDE comparisons from independent Rust.

## Evidence

All addresses are ELF VAs. [census.json](census.json) contains exact FDE
and LSDA positions, target bytes, object symbols, fields, destinations,
negative builds and selected caller instructions. The checker decodes
each cited caller from its FDE start.

* The [withdrawal enqueue path](../RE-008-node115-staking-withdrawal-queue/maturity-deadline/)
  [0x36cb770, 0x36cba51) calls 0x3ccfa20 at 0x36cb9cb and 0x3f16920
  at 0x36cb9d3. On the tree path, the three key words compare with
  signed setl/setg at 0x3ccfecf and 0x3ccfed3, then unsigned seta/sbb
  at 0x3ccfee4 and 0x3ccfef9. Ring search calls 0x4552940. The cleanup
  at 0x3ccfb9f scales each vector capacity by 32.
* The [clearinghouse caller](../RE-007-node115-risk-adl-slice-drop/)
  [0x446c200, 0x4472001) computes flags with setle at 0x446d25f and
  0x446d3a5. Both call pairs reach 0x3cd5c20 then 0x3f18f90. The
  first pair starts at 0x446d272, the second at 0x446d3c5. The tree
  compares an unsigned word at 0x3cd610e and subtracts the byte at
  +8 on equality. Ring search calls 0x455a070. The shift and lea at
  0x3cd5dc4 and 0x3cd5dc8 scale the vector capacity by 40.
* The latter entry calls 0x3dbe210 at 0x3cd5cf4. The corresponding
  object relocation names the precise Vec SpecFromIter definition
  compared here. The helper calls 0x390b5b0 three times, sharing that
  destination with the entry. Its reserve call at 0x3dbe43a reaches
  0x43bd910. The collector is counted once, in rust-alloc.
* The insert at [0x3cdbf10, 0x3cdc4da) calls 0x3dc6170 at
  0x3cdbfbc. The collector calls 0x3907410 three times, drops a value
  through 0x38fd330 at 0x3dc63b0 and reserves through 0x43bd910 at
  0x3dc63fe. The drop releases a buffer at 0x38fd34a, checks the
  word at +24 and scales compact capacity by 32 at 0x38fd3ac.
  The three calls to 0x393bc90 and the guard at 0x38f5390 are
  separate iterator cleanup edges.

## Implementation and comparison

[time.rs](time.rs) and [flag.rs](flag.rs) instantiate the unchanged
src/node115-base/src/l1_map.rs. A tuple of i32, u32, u32 models the
withdrawal time. A u64 and bool model the second key. Arrays of four
or five u64 words model vector payloads of 32 or 40 bytes. The business
types, original field names and source spelling remain unknown.
Each entry build has a 40-byte outer row. Both entries check tree length
against 32 and promote a compact map on a miss at 64. Rust tests
exercise signed and high-bit key ordering, both flags, nonempty vectors,
tree lengths 0/1/31/32, a hit at 64 and promotion on the next miss.

[nested.rs](nested.rs) models the 104-byte row with a 20-byte key and
an 80-byte value containing a String, an L1Map at +24 and three u64
words. It uses the [action enums](../RE-001-i3920-hip3-check-and-subdeployers/subdeployers.rs)
and sets of 20-byte keys for the inner 32-byte rows. These are layout
hypotheses. The first relocation in the compiled insert selects the
collector symbol. Removing the second owning set iterator user gives
694 bytes instead of 785. A Rust test checks sizes, offsets and
preservation of populated inner sets across the 31/32 boundary.

| FDE range | Bytes | Raw equal | Fields | Equal outside fields |
|---|---:|---:|---:|---:|
| [0x3ccfa20, 0x3cd0027) | 1543 | 1489 | 14 | 1487/1487 |
| [0x3cd5c20, 0x3cd6230) | 1552 | 1498 | 14 | 1496/1496 |
| [0x3dbe210, 0x3dbe4ae) | 670 | 607 | 16 | 606/606 |
| [0x3dc6170, 0x3dc6481) | 785 | 718 | 17 | 717/717 |

All four STT_FUNC bodies agree after applying checked PC-relative
destinations to four-byte PLT32 or GOTPCREL fields with addend -4.
Each matches just one target FDE outside these fields. The checks
resolve relative allocator, panic and personality slots and the
_Unwind_Resume import. Register calls through loaded allocator pointers
remain ordinary compared instructions. No vtable operand occurs here.
Both entries have matching placed 32-byte CIEs, 84-byte FDEs and
56-byte LSDAs. Both collectors have matching 32/76/76-byte records.

Two clean builds agree per layout. Flipping only the first word's
signedness preserves the lengths but changes 82 bytes in the time entry
and 45 in the flag entry. Both changes start inside the tree searches.
The checker rejects short, extended and shifted inputs, one flipped bit
at every byte and incorrect kind, addend and symbol for each operand.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3, Capstone 5,
pyelftools and rustc +1.95.0. The checker stages each Rust source as
entry.rs beside the base map and the allocator declarations from
RE-001-node115-oracle-row-cleanup. The temporary builds use
`rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes --crate-name=entry entry.rs --crate-type=cdylib -Clto=thin -Ccodegen-units=16 -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all -o libentry.so`.
Only the independent Rust tests run. Comparisons use the saved
post-ThinLTO objects. Controls add `--cfg control`. Initial archival
used census.py --save and register.py --write.

```sh
p=research/work-items/RE-001-node115-l1map-vector-entries
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
for pair in '3ccfa20 3cd0027' '3cd5c20 3cd6230' '3dbe210 3dbe4ae' '3dc6170 3dc6481' '38fd330 38fd3e1'; do
  set -- $pair
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
```

## Remaining gaps

Both ring searches match raw (596 and 482 bytes). The time collector
0x3dc1f20 matches outside fields, consistent with the
[existing packet](../RE-002-node115-alloc-promotion-tree-rows/).
The iterator steps give 938/938 with differing instructions and
958/938 compiled/target bytes. The promotions give 393/394 and 397/398.
Next test shared sort instantiations in an upstream rlib to resolve
those two one-byte differences. The nested insert itself gives
1412/1482 bytes and stays unregistered. No other helper, final-link or
component identity credit. No gate change.
