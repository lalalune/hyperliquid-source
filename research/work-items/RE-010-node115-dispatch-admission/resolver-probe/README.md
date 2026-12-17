# RE-010 #3924 • Override resolver: opaque helper and non-Freeze account

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Target: the two-hop override resolver, ELF FDE [0x2a8ab70, 0x2a8ae55),
741 bytes, 181 instructions, stack reservation 0x68. Static analysis
and synthetic Rust only. This packet **narrows** the resolver residue:
with only RIP displacements and call/branch targets masked, the
committed candidate leaves 83 of 181 target instructions unmatched and
the best model here leaves 27. It registers no window, matches no
bytes and requests no gate. The committed candidate in
../override-return (src/action-dispatch/tests/override_admission/native.rs)
is unchanged.

## Replay from repository root

~~~sh
q=research/work-items/RE-010-node115-dispatch-admission/resolver-probe
python3 -B "$q/probe.py" > "$q/offline.log.new"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

offline.log is the stdout of probe.py preceded by the command line.
Needs rustc 1.95.0, Capstone 5 and pyelftools. Each body is built twice
and the two builds must be identical.

## Method

model.rs is the layout projection of ../native.rs reduced to the
resolver: 0xd0 ring entries, account at entry +0x18, target at account
+0xa0, map at +0xa18 with the BTreeMap niche in the VecDeque capacity.
The ring search helper (VecDeque::binary_search_by behind
inline(never)) and Account come from ext.rs or ext_cell.rs. ext_cell.rs
puts a Cell<u64> at account +0x98, so Account is not Freeze; size and
target offset are unchanged. Four modes: local (helper module in the
same crate), cross (helper in a separate rlib, opaque at the call),
local_cell and cross_cell. variants.json holds nine resolve bodies,
including the committed Cell form. Metrics, all in probe.json:
raw-text unmatched instructions (difflib over instruction text with
only RIP displacements and call/branch targets masked, so stack offsets
and the frame size count), raw-text hunks, hunks with every immediate
masked (registers exact or normalized) and bytes equal at the same
offset. Ranking uses raw-text unmatched instructions. The best body is
also built in a linked mode: ext_cell.rs as a module of a binary crate
with -Clto=thin -Ccodegen-units=16, linked by the system linker, and
resolve read from the executable's symbol table. Nothing built is run.

## Observations (offline.log, probe.json)

1. committed_cell/local (the committed model): 742 bytes, frame 0x88,
   83 target and 83 model instructions unmatched.
2. mut_key_value_select/cross_cell is best: 751 bytes, frame 0x68,
   27 target and 30 model instructions unmatched, 19 raw hunks:
   ~~~rust
   let mut user = *user;
   let row = ctx.map.get(user)?;
   let second = ctx.map.get(row.target);
   user = row.target;
   Some(second.map_or(user, |r| r.target))
   ~~~
   with get(&self, key: User). Same as the target: the entry copy of
   user at [rsp+0x20], the second key copy at [rsp+0x40], the late copy
   of the first target back into [rsp+0x20], the pointer select and one
   20-byte write, the shared tag store reached from the miss path, and
   the 0x68 reservation. The residue (best diff in offline.log) is the
   output pointer: the target spills rdi at entry to [rsp+8] and keeps
   it in rax at the shared tail (tag in cl), the model spills rdi on
   each path and uses rdi with the tag in al and a final mov rax, rdi.
   Because of that, the ring-base and output-pointer spill slots
   ([rsp] and [rsp+8]) are swapped throughout.
   The two helper calls differ only by the model's GOT-indirect call,
   and two padding NOPs differ.
3. The same body in local_cell, cross or local mode is 26/40/41 raw
   hunks away. Neither factor alone gives the copies and the frame.
4. committed_cell/cross_cell (the committed spelling with both model
   changes) leaves 33/34 instructions unmatched with frame 0x68.
5. Linked mode (mut_key_value_select/linked_thinlto_cell): 744 bytes,
   frame 0x68, 29 target and 30 model instructions unmatched, and no
   call instruction left in the diff. The helper is a same-crate symbol
   in another codegen unit and both calls are direct, as in the target.
   The output pointer residue of item 2 is unchanged.
6. fallback_after_search/cross_cell has the target size (741 bytes)
   and 9 hunks with every immediate masked, but its frame is 0x48 and
   both keys share one slot, so it leaves 35/34 raw-text instructions
   unmatched. The immediate-masked counts hide stack layout; the raw
   view is the ranking metric here.

## Inference

Three conditions together give the target's stack and copy shape:
the ring search 0x24cd450 is opaque to the caller's optimizer (the
linked mode fits a same-crate helper in another codegen unit under
ThinLTO, which also gives the direct calls), the
account type is not Freeze (a read through a shared reference is not
assumed stable across calls), and one mutable key holds the user and
then the first hop's target. The Cell position, the field type and the
exact spelling are not observed. The committed Cell on the user
argument is not needed to explain the entry copy.

## Unknowns and next step

The output pointer spill and register choice are not reproduced. Next:
the caller-facing shape of resolve (method receiver, return type), then
carry the form into the override-return test with its replay.
