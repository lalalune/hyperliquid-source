# RE-008 #3928 · The validator profile vector collector

Staking dependency path on Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8601f56194. Addresses are ELF VAs, ends exclusive.

## Question and evidence

Can the profile types from the [row constructor](../RE-008-staking-profile-rows/)
explain the 345-byte Vec collector reached from the large-map branch?
The full visitor build produces 344 bytes. The earlier
[sysroot census](../RE-002-node115-btree-once-wave2-census/) already
has the 345-byte template. This check keeps the actual Rust types of
the staking model and follows the collector's direct calls.

The branch above 64 unique rows calls 0x23a6840 at 0x2dadecb.
At 0x23a6856, `e8 15 20 f2 ff` enters 0x22c8870. The object reference
identifies the IntoIter specialization of SpecFromIter for
(CValidator, CValidatorProfile). The separate driver instantiates that
specialization from the same library. Only the instantiating crate
suffix in the symbol changes.

| Complete FDE interval | Inferred role | Raw equal | Fields |
|---|---|---:|---:|
| [0x22c8870,0x22c89c9) | Vec collector | 316/345 | 8 |
| [0x231e050,0x231e0de) | reserve and handle errors | 130/142 | 3 |
| [0x231dc90,0x231dd79) | finish growing allocation | 217/233 | 4 |
| [0x2823020,0x28230bd) | IntoIter drop | 149/157 | 2 |
| [0x23018e0,0x230196c) | Vec drop | 132/140 | 2 |

The first function calls memmove through 0x64df568 at 0x22c894e
and memcpy through 0x64df508 at 0x22c899d. The reserve call is at
0x22c8984. The cleanup calls at 0x22c89ae and 0x22c89b6 reach the
two distinct destructors. Both load 0x64df4a0 for the two string
deallocations. The final call at 0x22c89c3 reaches panic_in_cleanup
through 0x64df4c0. The 344-byte comparison has no such final field.

## Comparison and limitations

Build two independent drivers with the allocator implementation of the
state harness and two collection roots. No new dependencies. The saved
post-ThinLTO code matches 944 of 1017 bytes raw and 941 of 941 bytes
outside 19 four-byte PLT32 and GOTPCREL fields. Placing the fields
with observed destinations and addends of -4 reproduces 1017 bytes.
The verifier checks the symbols, call instructions, GOT slots and four
register calls. Truncation, shifting the start and a changed opcode fail.
A bit change in each displaced field passes the mask and fails full
equality. See [records.json](records.json) for both body hashes, original
code, relocations, destination instructions and unwind records.

Three complete frames agree after placement. Two **do not**.
FDEs 0x10ed478 and 0xd58228 measure 80 and 76 bytes respectively.
Their object counterparts measure 84 and 80. Each has four additional
trailing DW_CFA_nop bytes. Compare the recorded range, CFI prefix
and target CIE address separately, retaining both records. The 40
LSDA bytes at 0x20a4b4 agree without masking. This does not establish
placed CIE equality for those two functions or full unwind identity.

These are separate compilations. The collection driver does not
repair the divergent body inside the larger visitor build. No combined
link, new registry entry, ownership change or gate credit. The GOT
pointees, PLT runtime and caller beyond the recorded edge remain
boundaries. Next check which imports change the collector's cleanup
in the full visitor codegen unit.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. First replay the row constructor
packet for p82a and p82b. Use fresh output directories.
The dummy linker retains object files. No node or driver execution.

~~~bash
p=research/work-items/RE-008-staking-profile-collect
for v in a b; do bash "$p/build.sh" "work/json5/p82$v" "work/v82$v"; done
python3 -B "$p/verify.py" work/v82{a,b} >work/collector.log
cmp "$p/offline.log" work/collector.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x22c8870 --stop-address=0x22c89c9 artifacts/node/115/hl-node
~~~
