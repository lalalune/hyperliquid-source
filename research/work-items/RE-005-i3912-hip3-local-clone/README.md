# RE-005 #3912 local Hip3DeployAction clone

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `8707c1e5ddce4c6bedd22ad23cd6d958c9df8bab`.
Only static ELF evidence and clean-room Rust builds are used. No captured executable runs.

## Result

The full FDE for `0x5201f30..0x52037d0` and the complete Rust STT_FUNC are both
6,304 bytes. [records.json](records.json) records 5,864 raw equal bytes and
5,836 of 5,836 equal outside the object's 117 four-byte relocations. Resolving the fields
at the observed addresses reproduces all 6,304 bytes. This uses the captured layout.
No relaxation, opcode mask, hand-written assembly or target body is used as source.
[bodies.bin](bodies.bin) starts with the unplaced object bytes. The remaining records
are comparisons only. The candidate keeps the original action-wire ID and the full
[previous negative result](../RE-005-node115-p08-hip3-deploy-clone) as `prior_candidate`.

The local Action clone at `0x51f5970` uses the 92-entry table at `0x91dd90`.
Index 68 after subtracting 0x86 selects tag 0xca at `0x51f6be1`. The call at
`0x51f6beb` passes input +8 to `0x5201f30`. The caller copies the 160-byte payload
to output +8 and writes the tag. The callee has 18 outer entries at `0x91dfb4`.
The last selects the Star path at `0x52025dd`. The first three of its seven proxy
entries at `0x91dffc` share `0x5202ad4`. Both arrays agree with the unlinked
table relocations. Each entry lands on an instruction boundary.

## Why the previous object was short

At +0x17db the exceptional cleanup of the optional display name has
`lea rax, [r15*2]`, `test rax, rax`, `je`. In this layout the branch skips deallocation
for either zero capacity or the high-bit sentinel. The former two-unit reconstruction
generated `test r15, r15` and `jle` there. The mismatch was eight bytes.

[build.sh](build.sh) uses the locked [local Action harness](../RE-005-node115-action-clone-local/harness)
and the [sibling's model patch](../RE-005-i3912-clone-wire/hip3.patch). It keeps the
same optional assets, seven per-coin maps and one-byte optional boolean layout witness.
[local.patch](local.patch) avoids taking the Hip3 clone address directly and retains
a standard `BTreeMap<u64, Action>::clone` instantiation. With four binary crate codegen
units the resulting map, vector and main contexts produce three internal copies of the
same Rust symbol. This retention choice tests compiler placement. It does not establish
that such an action map appears in the original source.

| Caller | Rebuilt caller size | Hip3 payload size | Comparison |
|---|---:|---:|---|
| 0x51f5970 | 4,942 | 6,304 | Local #115 pair |
| 0x5b3ea20 | 4,898 | 6,219 | Reproduces [the separate instance](../RE-005-i3912-clone-wire) at 0x5b58140 |
| Extra control context | 5,039 | 6,212 | No attribution |

The object symbol section and the independently linked probe's call displacement
select the two actual pairs. The same spelling alone is ambiguous. Removing the
additional map reference gives only 6,212 and 6,219 bytes at four units.
At two units the control gives 6,219 bytes and the original p08 6,296-byte body
with the exact earlier SHA-256. No prior packet is changed.

## Independent checks and limits

* [check.py](check.py) uses the sibling's ELF and disassembly routines with the
  current checkout's artifact. It checks the exact CIE, personality, 68-byte CFA
  program and 225-byte LSDA with all 36 call sites, including landing boundaries.
  The only pointer normalization in this comparison is resolution of unwind
  references by the repository's unwind parser. There is no CFA padding difference.
* The local text has 33 PLT32, 78 GOTPCREL and six PC32 relocations. Thirty direct
  fields bind 19 local callees. Three reach the `_Unwind_Resume` thunk. Seven GOT
  slots resolve through dynamic relocations. This checks each slot and the object
  symbol. It leaves the internal implementation of allocation, memcpy, String clone
  and error handling to their own packets.
* Two PC32 fields select the tables. Four reference the Rust panic Location
  at `0x64a3eb8`, in `alloc/src/collections/btree/map.rs` line 306, column 46.
  The verifier follows data relocations for six source Locations and checks two
  additional assertion strings across the recorded matching bodies.
* Sixteen local callee bodies and their complete unwind records agree. The
  three remaining VecDeque clones have target/build lengths of 1,210/1,055
  at `0x5842570`, 921/1,064 at `0x58310c0`, and 1,162/1,016 at `0x5831460`.
  The replay also checks pre-existing independent compiler evidence for each of
  those target bodies. Concrete generic types and equivalence of these three
  functions in the present build remain open.
* Two clean builds give the same 36,660 source bytes. Only for comparing build
  labels, the verifier disregards Rust symbol hashes, LLVM suffixes and the
  anonymous numbering of separately verified data. Original labels, relocation
  addends, positions and types remain in the evidence. Mutation controls check
  the cleanup opcode, every local field and every local switch entry.
* This is one replacement. It gives no additional credit for callers, the alternate
  instance, callees or data. The original names, optional-field semantics, complete
  wire contract, whole ELF and milestone gates remain open.

## Reproduce offline

Use Linux x86-64, rustc 1.95.0, GNU patch, the checkout's locked vendors,
Python 3.12 and Capstone 5.0.7. Run from the repository root with fresh scratch
names. [offline.log](offline.log) records the two builds, replay and source controls.

~~~sh
d=research/work-items/RE-005-i3912-hip3-local-clone
bash "$d/build.sh" hipone
python3 -B "$d/check.py" --objects work/hipone --controls --candidate work/candidate-helper.json
bash "$d/build.sh" hiptwo
python3 -B "$d/check.py" --objects work/hiptwo --controls
bash "$d/source_controls.sh" hipone
python3 -B "$d/check.py" --controls
python3 -B -m unittest discover -s tests -p 'test_action_wire_hip3_local_clone_115.py' -v
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

For an isolated checkout, set `CLONE_PACKET` to the separate
`RE-005-i3912-clone-wire` directory. To regenerate the evidence add `--write`
to the first object comparison. The optional candidate writes under ignored
`work/` only. No registry is updated by this packet.
