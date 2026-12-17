# RE-002 #3929 · Node #115 sized deallocation in Rust drop glue

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `86d2e3f72e3edfbfaf2491c08ce9dc6130c27875`. Can the allocator
slot identified independently in the ThinLTO census predict the remaining
short destructors? Foundation is the research allocation. All selected
comparisons are rust-core. No gate changes.

## Evidence

Change types: non-ui

Proof of change: 210 previously uncovered complete .text FDEs match
36 rustc 1.95.0 drop_in_place sections. The compiler inputs match
7,022 of 8,283 bytes before placement. Placing 333 GOTPCREL fields
gives 8,283 equal bytes with no masks. The two clean builds produce
identical selected sections, relocations and placed bodies. Each slot
shifted by eight fails. Tests reverse all placements to compiler zeroes
and reject a changed symbol, addend, relocation kind, overlap, instruction
bit, operand bit and truncated target extent.

At ELF VA 0x143aa60..0x143aa90, two capacity checks guard a call at
0x143aa72 and a tail jump at 0x143aa88. Their four-byte fields are at
+20 and +42. Both use the same GOT slot. This shape also occurs at
0x36cf290 and 0x4f2fdd0. The (String, String) probe reproduces 102 such
extents. The other shapes probe scalar array vectors, optional storage,
boxes and strings at different offsets. Multiple layouts can emit the
same instructions. No concrete node type or caller ownership is inferred.

Use the [external slot evidence](../RE-002-node115-thinlto-external-slots-link/bindings.json)
for _rjem_sdallocx. Check 0x64df4a0 in .got and the unique RELATIVE
entry targeting FDE 0x635de30 in the authenticated ELF. The existing
[allocator ABI adapter](../RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs)
spells its sized-release call _rjem_je_sdallocx. Treat that one symbol
as the same ABI role for code generation. Only the default allocator
is used in executed Rust tests. The adapter models lowering and does
not establish allocator implementation identity.

Extract all 902 allocator-only drop sections in the probe codegen units
with pyelftools 0.33. Require zero compiler fields, kind 9 and addend
−4. For each same-length unregistered FDE, write slot − (start + offset + 4)
to each compiler field before comparing any captured instruction. Accept
only full equality and unique section selection. compiler.json pins the
selection, sections and fields. comparison.json retains ELF VAs, FDE
pointers, raw differing offsets, body hashes and offsets in placed.bin.
The base selection excludes existing comparisons of any attribution.

Test results: Both release builds and three Python replay tests passed
on Linux x86-64 with Python 3.12.3, Rust 1.95.0 and LLVM 22.1.2.
The only dependencies are the Rust sysroot (MIT OR Apache-2.0) and
the above MIT probe adapter. No target execution.

Runtime logs: See [offline.log](offline.log). From the repository root
run the following to replay stored results and independently rebuild.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-cleanups
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py"
python3 -m unittest discover -s tests -p test_deps_wave_cleanups_115.py -v
bash "$p/build.sh"
```

For full selection replay, use `git show 86d2e3f72:research/byte-windows.json >work/remote42.json`
then `bash "$p/build.sh" --base work/remote42.json`. This regenerates the
three comparison files. No whole-ELF, unwind metadata, type, vtable or
caller equivalence. Next isolate the multi-call vector destructors whose
element-drop routines vary independently of the deallocation slot.
