# RE-010 #3924 • Override resolver: helper opacity explains the key copies

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Target: the two-hop override resolver, ELF FDE [0x2a8ab70, 0x2a8ae55),
741 bytes, stack reservation 0x68. Static analysis and synthetic Rust
only. This packet **narrows** the resolver residue from 31 to 17
instruction hunks (registers exact; 24 to 16 with registers
normalized). It registers no window, matches no bytes and requests no
gate. The committed candidate in ../override-return
(src/action-dispatch/tests/override_admission/native.rs) is unchanged.

## Replay from repository root

~~~sh
q=research/work-items/RE-010-node115-dispatch-admission/resolver-probe
python3 -B "$q/probe.py" > "$q/offline.log.new"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

offline.log is the stdout of probe.py preceded by the command line.
Needs rustc 1.95.0, Capstone 5 and pyelftools. Each variant is built
twice per mode and the two bodies must be identical.

## Method

model.rs is the layout projection of ../native.rs reduced to the
resolver: 0xd0 ring entries, account +0x18, target at account +0xa0,
map at +0xa18 with the BTreeMap niche in the VecDeque capacity. The
ring search helper (ext.rs, VecDeque::binary_search_by behind
inline(never)) is linked two ways. local: a module of the same crate,
so LLVM sees the helper and infers readonly and nocapture for the key
pointer. cross: a separate rlib, so the call is opaque. variants.json
holds seven resolve bodies, including the committed Cell form.
Hunks come from difflib over instruction text with RIP, branch and call
immediates replaced by N (registers kept or replaced by R).

## Observations (offline.log, probe.json)

1. Committed Cell form: 742 bytes, frame 0x88, 31 exact hunks (local).
2. Every variant except mut_key_early_return gets fewer exact hunks in
   cross mode than in local mode (that one goes from 33 to 36).
3. pointer_select in cross mode is the best body: 721 bytes, frame 0x58,
   17 exact hunks, 16 normalized:
   ~~~rust
   let row = ctx.map.get(*user)?;
   Some(*ctx.map.get(row.target).map_or(&row.target, |r| &r.target))
   ~~~
   with get(&self, key: User) taking the key by value. It reproduces the
   target's entry copy of user into a stack slot, the stack copy of the
   first target used as the second search key in both map arms, and the
   final pointer select (test rbx; cmov) feeding one 20-byte write.
   In local mode the same body uses the caller and map pointers directly
   for both keys (29 hunks).
4. The 17 remaining hunks (best diff in offline.log):
   9 spill slot offsets ([rsp] versus [rsp+8], [rsp+8] versus [rsp+0x10]);
   1 unrelocated GOT field (memcmp load at +0x58, object shows [rip]);
   2 helper calls at +0x116 and +0x262 (target direct call to 0x24cd450,
   model calls through the GOT because the helper is in another rlib);
   2 padding NOP encodings at +0x9b and +0x186;
   3 tail hunks: the target copies the first hit's target into the
   entry key slot [rsp+0x20] after the second search and selects that
   slot, while the model selects &row.target in the ring directly.
   The missing 0x10 of frame comes with that slot.
5. row_select (unwrap_or(row).target) in cross mode also gives 17 exact
   hunks. value_select, local_copy_select and both mutable-key forms do
   not beat 21.

## Inference

The target's key copies are what rustc emits when the ring search is
not visible to the caller's optimizer. That fits 0x24cd450 being a
VecDeque::binary_search_by instance compiled in another codegen unit or
crate, with a direct call after linking. The Cell in the committed test
is not needed to explain the entry copy. The resolver returns a
pointer-selected target, not a value-selected one. The exact Rust
spelling, the helper's crate and the codegen unit layout are not
observed.

## Unknowns and next step

The tail copy into [rsp+0x20] is not reproduced by any tested form.
The direct-call model (helper in another codegen unit of the same
crate) is not built here. Next: put the helper in a separate codegen
unit (-Ccodegen-units with module partitioning) to remove the two call
hunks, then test fallback forms that keep a separate copy of the first
target alive after the second search.
