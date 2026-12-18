# RE-001 #3906 foundation — distinguish the limb-key constructor at 0x2da83d0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference e8398345f8. One complete constructor comparison,
relocation-qualified. No helper, alternate instance or gate credit.

## Evidence

Does a match of the constructor identify its ordering implementation?
Two compilations of the limb comparison agree. The control using the
vendored U256 order gives the same constructor text but fails both
the exception table and the short sort comparison.

All ranges are ELF VAs in .text, mapped through PT_LOAD. FDE 0x11a2890
covers [0x2da83d0,0x2da858c). The five E8 sites decoded from caller
starts are 0x27c44ba, 0x27c55e1, 0x27f8775, 0x280495b and 0x280e287.
See census.json for the starts, field offsets, destinations, symbols,
hashes and unwind bytes. See offline.log for the compiler, decoder
versions and comparison output.

| Range | Raw equal | Equal outside RELAs | LSDA bytes |
| --- | ---: | ---: | ---: |
| 0x2da83d0..0x2da858c | 416/444 | 416/416 | 28 |
| 0x23a5350..0x23a54dd | 362/397 | 361/361 | 32 |
| 0x24d5b00..0x24d5c4e | 308/334 | 302/302 | 20 |
| 0x26cbc00..0x26cbd43 | 323/323 | 323/323 | absent |

At +0x23 lengths 0 and 1 skip sorting. At +0x14f lengths 2 through
20 select the short sort. At +0x17a the long sort goes through
0x64e8470. At +0x49 two 16-byte lanes compare keys 64 bytes apart.
An equal pair yields 0x8000000000000001 and a conditional free.
At +0xad lengths through 64 select the ring and its shrink call.
The larger case calls tree collection and stores 0x8000000000000000.
This supports the base L1Map family attribution in
RE-001-node115-foundation-owner-evidence/functions.tsv.

The short sort subtracts four words in low-address-first borrow
order starting at 0x26cbc71. It takes the unsigned borrow at 0x26cbc92
and combines the differences before testing that borrow. Thus a low
word of MAX with all higher words zero precedes [0,1,0,0]. Both the
constructor and the tree collector reach this same sort, and the two
corresponding object symbols have identical bodies. The 32-byte value
and the key's nominal type are layout hypotheses.

## Reproduce

Run at repository root with assertions enabled. Use fresh directories.
The probe uses rustc directly, no package resolution. build.sh compiles
vendored ruint 1.21.1 and ruint-macro 1.2.1 from
src/node115-l1-block-number-precompile/vendor, and a temporary copy of
src/node115-base/src/l1_map.rs with the adjacent-pair scan specialized
to array_windows as in RE-001-map-key-order-3cb2780. The allocator
driver, unwind comparison basis and registration pattern come from
RE-001-node115-l1map-composite-rows. Only post-ThinLTO relocatable
objects supply code. Never load the probe library or execute the node.

```sh
p=research/work-items/RE-001-foundation-rows-2da83d0
bash "$p/build.sh" work/limb1
bash "$p/build.sh" work/limb2
bash "$p/build.sh" work/native native
python3 -B "$p/census.py" work/limb1 work/limb2 work/native >work/limb.log
cmp "$p/offline.log" work/limb.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check_copy.py"
python3 tools/byte_window_overlaps.py
for r in 2da83d0:2da858c 26cbc00:26cbd43 23a5350:23a54dd 24d5b00:24d5c4e; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

Regenerate with census.py --write. Commit e581b217f3 already registers
this range as node115-xcopy-2da83d0. Its equivalence rule allows different
addresses for equivalent callees. check_copy.py confirms the same body,
mask and target bindings and prints the three changed addresses versus
0x4dafd10. This packet tests the ordering and unwind evidence independently
and adds zero bytes to the registry. The checks cover full
STT_FUNC sizes, FDE bounds, direct callers, decoded call operands,
four-byte PLT32 or GOTPCREL fields with addend -4, slot bindings,
CFI (trailing alignment nops allowed) and LSDA bytes. Each successful
comparison rejects both extent changes and a bit flip at each byte,
including fields. The alternate constructor bindings at 0x3cb2780 and
0x4dafd10 fail the destination check for collection, shrink and short
sort. Their masked code fits. Neither is added here.

## Limits and next question

For native U256 the third LSDA interval begins at +0x16f instead of
+0x155 and still ends at +0x180. This omits the short-sort call.
The 277-byte native short sort also misses the 323-byte target. This
distinguishes generated code without establishing a difference in
mathematical order or the original dependency version.

The two long sorts at 0x3702b10 and 0x36fd800 are 259 bytes each,
versus 267 compiled. Next check why the probe emits a separate unwind
resume after the allocation error. Nested helper closure, allocator
identity, final placement and whole-ELF equivalence remain open.
No vtable reference was observed in the constructor.
