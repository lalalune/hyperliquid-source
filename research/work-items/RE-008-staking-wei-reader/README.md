# RE-008 #3928 · Wei callbacks used by CStaking

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. All coordinates are ELF virtual addresses.
Does the inferred self_delegation_requirement reader use the same
quantity visitor for a sequence, a negative integer and an invalid type?

## Evidence

The [CStaking dispatch](../RE-008-staking-cstaking-json-map/) at
0x1d793e0 calls 0x26fd6c0 at 0x1d7ad61. The verifier decodes that E8
and three additional sites in records.json, including 0x22aaf8e in
the optional reader and 0x279e866 in the staged reward map path.
The selected reader occupies [0x26fd6c0,0x26fdcc8), FDE 0x113292c,
LSDA 0x230730. The 33 signed displacements at 0x5f3ae4 select six
blocks. The exceptional indices are left bracket, f, n, t and left
brace. All other entries share 0x26fd87f. The build gives the same
partition with different offsets.

* The bracket block calls 0x25cdf70 at 0x26fd7e8. Its two tests
  through 0x1dbe700 surround a u64 read at 0x25cdfb1. Absence
  of the first value passes zero and 0x6431d50 to 0x2cf1300.
  When the second value is present, 0x25cdfe8 calls ignore_value.
  There is no third read here. The enclosing reader calls end_seq
  at 0x26fd80d.
* After the two parse_integer paths join, 0x26fd8ca tests R14 and
  0x26fd8cd skips the formatter on a nonnegative signed value.
  The call at 0x26fd8d8 reaches 0x25cdda0. Its format template
  at 0x448f62 identifies WeiPriv and visiting i64. The i64 display
  reference uses 0x64e0bc8, and the custom error callee is 0x2e324f0.
* Both invalid_type calls use the same 32-byte table at 0x6431d50
  as the sequence length error. Its drop, size and alignment words
  are 0, 0 and 1. The RELATIVE entry at +24 selects 0x25eba20.
  The actual object symbol is Expected::fmt. Its body uses the
  template at 0x43df38 with an empty string slice (1, 0) at
  0x453aa0 and the Display method at 0x24a7c50. These resolve
  the expected text to “u64 for WeiPriv”. The two formatters
  share the format_inner slot 0x64df6e8.
* The compiled cleanup calls share a 116-byte Result drop with
  a 206-byte io error representation drop. The latter is also
  reached directly. The observed destinations are 0x26ab310
  and 0x26ae520. The compiler reuses a different quantity's
  Result drop symbol, so these bytes do not identify the nominal type.

## Implementation and comparison

The MIT probe uses the locked [state harness](../RE-008-alt-state-type-decoders/)
with the eleven-unit partition and both retained walks from the
[epoch comparison](../RE-008-staking-epoch-drop-paths/). It supplies
the empty suffix as a constant argument, keeps visit_seq out of line,
and places the io drop users on Wei. These are build choices.
The earlier 1626-byte candidate in the CStaking packet inlines the
sequence visitor. Two new builds give a 1498-byte reader against
1544 bytes. No mask across unequal extents. The object calls the
sequence helper through the GOT instead of E8, retains one 103-byte
Error drop and has one fewer direct io drop and two fewer allocator
calls. The reader's read.rs Location agrees on path and column but
differs at line 597 vs 570. Both de.rs Locations agree. The smaller
error and peek_error targets remain unmatched.

For 23 distinct helper FDEs, 6149 of 6639 bytes agree raw and all
6115 outside 131 four-byte object fields agree. The same build
matches 673 CFI and 100 LSDA bytes. For the six bodies in LINKS
(726 bytes), the verifier checks all 28 fields using the target
destinations, follows compiled symbols and compares the placed bytes.
The other comparisons stop at the helper's own fields. The record
retains the unplaced code, fields, digests, unwind and failed pairings.
These are observed placements. Addresses were not predicted by a linker.

Within [0x1400000,0x2feb3b0), 11 sequence bodies, seven signed-error
formatters and seven Expected methods fit the respective masks. Only
one in each set refers to the indicated table or template. For example,
0x25cdac0 fits the sequence mask but uses 0x6431d70 with a different
method. The verifier also rejects truncation, a one-byte shift, opcode
corruption and a masked displacement flip after placement.

All helper addresses already have registry entries. No new byte credit
or gate change. The reader and CStaking caller remain unequal. Dynamic
binding, transitive helper data, CIE and personality linkage, whole-ELF
layout and execution remain open. Next isolate the out-of-line Error
drop at object +0x352 from the inlined io cleanup on the other branch.

## Reproduce

Run at repository root on Linux x86-64 with cargo and rustc 1.95.0,
release ThinLTO, import limit 95, Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. Use fresh build names. No candidate or captured
executable runs. The linker is disabled.

~~~sh
p=research/work-items/RE-008-staking-wei-reader
bash "$p/build.sh" j73
bash "$p/build.sh" k73
python3 -B "$p/verify.py" work/json5/{j73,k73} >work/wei-replay.log
cmp "$p/offline.log" work/wei-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x26fd6c0 --stop-address=0x26fdcc8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x25cdf70 --stop-address=0x25ce026 artifacts/node/115/hl-node
~~~

Use --write on the verifier to regenerate records.json.
