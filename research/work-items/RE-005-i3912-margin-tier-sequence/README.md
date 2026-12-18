# RE-005 #3912 · RawMarginTier sequence inside perpDeploy

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component action-wire, dependency vendored-crates. Reference 9cff7675d4.
Static question: how does the insertMarginTable arm buffer its tier list?

## Evidence

ELF VA 0x459f900–0x459fe24 (exclusive), FDE 0x12b3420, 1,316 bytes.
The census captures the following input blocks and resolves the calls
and literals directly. The outer functions are caller context only.

* The pretty Action writer 0x36aef70 loads perpDeploy and calls 0x36a8550
  at 0x36b1486. The insertMarginTable block at 0x36a88d2 passes index 4,
  two fields and a 17-byte name. The marginTable field calls 0x467dcf0
  at 0x36a896e. That writer calls 0x469cca0 at 0x467dd0d.
* The RawMarginTable writer adds 24 to its input and passes the resulting
  pointer in rcx with the 21-byte name UnvalidatedCollection to 0x459f900
  at 0x469ce54.
* The callee reads length at +16 and checks both high bits and a
  0x7ffffffffffffff8 byte limit for 64-byte output slots. A zero count
  skips allocation of the element buffer, uses address 8 and bypasses
  the loop. It still constructs the outer box.
* It reads the data pointer at +8 before allocating. Input advances by
  16 bytes. The loop allocates 160 bytes for two fields of RawMarginTier.
  The first word goes in rcx for lowerBound at 0x459fa74, destination
  0x45a7a30. At 0x459fa79 it reads one byte at +8. Two boxes place
  MaxLeverage inside Unvalidated for maxLeverage. The two growth
  calls use different slots for fields and elements. The sequence
  uses Content tag 21 and the outer newtype uses tag 19.

## Interpretation and controls

The independent Rust model uses a 16-byte tier with Unvalidated<u64>
and Unvalidated<MaxLeverage>. The byte load does not prove NonZeroU8
validity or a decoder constraint. Only the buffered Content newtype
function is compared. Enclosing driver types and additional callers
are code-generation inputs. Rows and Words retain method pointers
for a dynamic newtype name. The scratch serde build keeps tuple and
variant operations outlined and inlines SerializeSeq::serialize_element.
The two append functions in its build script supply additional Vec
users. These are build hypotheses. No compiler flags are attributed
to the original build.

Creating the iterator before serialize_seq gives 1,197/1,316 raw equal
and 1,188/1,188 outside 32 four-byte object RELA fields, for both clean
builds. Only PC32, GOTPCREL and PLT32 displacements with addend -4
are masked. The linked body passes as well. The same-length late-iterator
control has 115 differences outside its own RELA fields. Its bytes and
comparison are retained in census.json. The checker rejects short and
extended bodies, flips one bit per byte, and checks that each masked
mutation changes the destination.

The operand records include the five literals, GOT targets, calls and
_Unwind_Resume import. The malloc address loaded at +188 feeds three
calls through rbx. No vtable call observed. CFI agrees after excluding
the CIE distance, initial PC, personality and LSDA displacements. All
113 LSDA bytes at 0x3426c4 agree.

## Limits

The lowerBound helper takes the word by value but is 381 bytes versus
285 in the target. RE-005-i3912-vote-buffered-words separately matches
that target with a different build. Allocation is 178 versus 194 and
both growth helpers are 94 versus 100. The 1,005-byte Content drop
differs at 32 positions outside relocations. The two Vec drops, panic
and allocation error helpers, and personality agree outside relocations
as context only. Final placement, helper closure and full component
identity remain open. One dependency window, no gate change. Next
resolve the extra stack slot in the 1,721-byte MessagePack candidate
for 0x45a25c0 (target 1,704).

## Replay

From the Linux x86-64 repository root with cached locked dependencies.
The build uses rustc 1.95.0, opt-level 3, ThinLTO and one driver codegen
unit. See build.sh for exact flags and offline.log for the versions,
hashes and original scratch paths. No node or visor execution.

```sh
d=research/work-items/RE-005-i3912-margin-tier-sequence
unset CARGO_TARGET_DIR
bash "$d/build.sh" work/l74/te
bash "$d/build.sh" work/l74/tf
python3 -B "$d/census.py" --builds work/l74/te work/l74/tf
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use fresh output directories. Initial recording adds --write to the
two-build check. Initial registration uses `python3 -B "$d/register.py"`
and `make catalogue` after staging the packet.
