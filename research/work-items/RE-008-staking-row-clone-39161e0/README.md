# RE-008 #3928 · Identify the clone upstream of staking inventory lead 0x3bcbc80

Orderbook allocation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6e99ebf176, ownership checked against c4e583b495. All VAs are
ELF addresses, ends exclusive. Static only. No gate change.

## Evidence

The [staking inventory](../RE-008-node115-staking-mapped-inventory/inventory.tsv)
bracketed the constructor 0x3bcbc80 by proximity. Two actual call chains
give better ownership evidence. In 0x38cf3b0 the call at 0x38cf3cd
clones into the temporary passed at 0x38cf3da to 0x38774d0. In 0x4192d80
the corresponding calls are 0x4193100 and 0x4193115 using RSP+0x180.
At 0x4193122 the latter caller passes RSP+0xa0, the converted result,
to [0x38fe7b0](../RE-001-book-cleanup-38fe710/). The
[book conversion](../RE-001-node115-residual-book-user/) calls
[0x3bcbc80](../RE-008-staking-row208-3bcbc80/) at 0x38775b2.
The two widths and the four serialized keys support the book user
interpretation. No staking byte credit is requested for either row.

[0x39161e0,0x3916353) is the clone. FDE 0x122580c, CIE 0x103d604,
LSDA 0x2d398c. A nonempty tree at +64 calls 0x3924af0, then the
leading deque calls 0x4587ff0. The map at +32 takes the nonempty tree
path to 0x392a5e0 or the deque path to 0x45838b0. Both nonempty tree
checks have null-root failure branches. The two PC32 references at
+287 and +300 converge on 0x646f278. Its file pointer resolves to
0x4449e9, a 90-byte rustc alloc btree/map.rs path, line 306 column
46. The verifier follows the object symbol across compilation units
and checks the file relocation, bytes and coordinates. A later failure
releases the leading allocation with capacity times eight and drops
the cloned tree through 0x392f8e0.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12 and pyelftools
0.33. probe.rs uses the row constructor's allocator and layout model.
The verifier reuses its ELF and build routines and records the command
in census.json. Two builds use ThinLTO, 16 codegen units, import limit
50, inline threshold 150 and no final link. Only system-allocator
Rust layout and independent-copy tests run.

~~~sh
p=research/work-items/RE-008-staking-row-clone-39161e0
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x39161e0 --stop-address=0x3916353 "$elf"
objdump -d -Mintel --start-address=0x41930f5 --stop-address=0x4193127 "$elf"
objdump -d -Mintel --start-address=0x38cf3b0 --stop-address=0x38cf3e6 "$elf"
python3 -B "$p/census.py" >work/row-clone.log
cmp "$p/offline.log" work/row-clone.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Results and limitations

Fieldwise copying yields 329 raw equal bytes and 371 placed bytes.
The deque helper at 0x45838b0 gives 861 raw and 913 placed. Only the
clone is new. Both are unique with their full edge sets. Twelve and
thirteen zero-input PC32, PLT32 or GOTPCREL operands use addend -4 and
S+A-P, using slot addresses for GOT. No other masks. CFI agrees after
four extra trailing object nops for the clone and none for the helper.
All 48 and 36 LSDA bytes agree. Every byte and every destination is
perturbed separately. Deriving the whole copy gives 384 bytes.
The tests vary ring/tree representation and 0/1, 11/12, 64/65 rows,
then mutate copied nested vectors and verify source independence.

The probe models an 88-byte layout. Tree key, deque element, source
payload and exact field names are hypotheses. Same-build lengths remain
696/773 for 0x3924af0, 866/2075 for 0x4587ff0, 2193/1258 for
0x392a5e0 and 639/730 for 0x392f8e0. Their bytes and fields remain in
the comparison. Whole-program helper and data closure remain open.
Next distinguish the leading deque element's clone behavior at 0x4587ff0.
