# RE-007 #3916 · Can a single built-in tier initializer retain both cleanup paths?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF and rustc object comparison. Reference base 1dbda9dbdd.
Addresses are virtual, ends exclusive. The root is the same risk initializer
as in the [first comparison](../RE-007-risk-builtin-tier-init/).
All helpers are dependencies of that root. No additional registration,
ownership or gate changes.

## Result

Yes. In the earlier [ELF investigation](../RE-002-i3929-elf-margin-init/)
the byte-compatible collector and the array drop came from different builds.
In the first risk comparison the array drop was 16 bytes short and the
conversion had four extra trailing CFA nops. The trim build here reaches all five
direct Rust helpers and eight further distinct bodies with matching code
outside object relocations and equal parsed unwind records. This includes
the same 938-byte iterator reached from collection and tree cleanup.

| Direct edge from 0x38dfb50 | Node destination | Bytes | Raw equal | Outside fields |
|---|---|---:|---:|---:|
| +0x155 insertion | 0x370dff0 | 292 | 268 | 268 |
| +0x1bf collection | 0x3db1bd0 | 689 | 634 | 633 |
| +0x1ca conversion | 0x3cc5bd0 | 294 | 269 | 266 |
| +0x583 tree cleanup | 0x38f0b50 | 139 | 136 | 135 |
| +0x595 array cleanup | 0x38f1390 | 941 | 925 | 925 |

The recursive insertion at 0x3511390, iterator at 0x39077c0, vector
reserve and grow at 0x43bd910 and 0x43bd550, deduplication at 0x3d9a120,
deque shrink and guard at 0x4565590 and 0x451fd30, and insertion sort at
0x4370370 bring this to **7,612/8,011 raw** and **7,607/7,607** outside
101 four-byte fields. Deduplication and insertion sort agree raw. The six
calls to the iterator count once. These are previously compared dependencies.

### Second build with vector reuse

[reuse.rs](reuse.rs) also retains a function that collects a vector's
own consuming iterator. In this build the large-map constructor at
0x387b360 measures **393 against 394**. At offset +0x152 rustc emitted a
five-byte direct call to driftsort_main. The node uses a six-byte indirect
call through 0x64e93b0, relocated to 0x36fb630. Pairing decoded instructions
shows equal non-control bytes throughout, corresponding internal branch
destinations and otherwise equal call forms. The checker follows the nine
actual operands separately. No byte is inserted, removed or counted for
this unequal pair.

This lets the same build reach 0x3d7be90 (417 bytes) and 0x3564290
(2,255 bytes) as well as the first thirteen code matches. Two insertion
sort symbols on the conversion and large-map paths resolve to one
section and the same 191-byte node FDE at 0x4370370. The **15 distinct**
bodies total **10,145/10,683 raw** and **10,139/10,139** outside 136
relocation fields. In this build 0x3cc5bd0 again has four extra trailing
DW_CFA_nop bytes. The other fourteen parsed unwind records agree.
The two builds overlap and their totals must not be added together.

## Method and controls

The [replay](replay.sh) reuses the previous Rust source up to main,
adds a [second caller](trim.rs) of VecDeque::shrink_to and uses four
codegen units in place of sixteen. A separate trim use keeps the generic
shrink operation callable. This is an experiment in compilation context.
The original source organization and compiler options remain unknown.

The [checker](check.py) follows the RELATIVE initializer pointer at
0x64fb8f0 and the corresponding object relocation from the 8,200-byte
cell. It pairs the 14 references in the unequal initializers using the
first packet's destinations and symbol constraints. For each matched
callee it follows the actual PLT32 field through both the local or
cross-unit definition and the signed displacement in the node. It checks
whole section and symbol sizes against FDE extents, compares parsed
range, CFA, CIE, personality, LSDA and types, resolves GOTPCREL slots
and checks PC32 literals and relocated Location paths. Only PC32, PLT32
and GOTPCREL operands with zero placeholders are excluded. Location
strings and literal bytes are retained in [comparison.log](comparison.log).

For each matched body a first-byte flip and a one-byte truncation fail.
The tree cleanup has 175 same-length masked candidates. Its caller
determines the selected address. The collector's first iterator call
redirected to 0x2444fa0 still passes the masked comparison and fails the
placement check. This substitution occurs only in memory.

The log lists each extent, both lengths and hashes, unwind differences,
counts and same-size masked candidates. Field lines give object offset,
relocation kind, addend, target offset, raw operand, destination, symbol
and any further GOT or data resolution. Offsets on those lines are decimal.

## Remaining gaps

The initializer itself measures 1,483 bytes against 1,450. Its iterator
construction still branches around the absent payload. The large-map
constructor at 0x387b360 measures 688 in trim and 393 in reuse against 394.
Both unequal extents receive zero byte credit. The latter is outside the
single-row path. Indirect destinations including driftsort_main and the
allocator are checked at the slot level only. No global layout, unwind
pointer encoding, runtime or component identity claim follows.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33, choose a fresh output directory.
The linker is a no-op. The checker compares two compilations per mode.

```sh
p=research/work-items/RE-007-risk-builtin-tier-callees
taskset -c 0-3 bash "$p/replay.sh" work/tier-callees
python3 -B "$p/check.py" work/tier-callees > work/tier-callees.log
cmp "$p/comparison.log" work/tier-callees.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
