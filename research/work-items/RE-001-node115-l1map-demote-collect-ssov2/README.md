RE-001 foundation/alloc: L1Map demotion collect, Vec::from_iter of a BTreeMap<u64, V> IntoIter (node #115 0x23722e0)
=====================================================================================================================

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: the FDE 0x23722e0 (875 B) matches one rustc 1.95.0 compiled function outside its 16 relocation fields
(raw-equal 790/875, 0 differing bytes outside relocations). Newly registered here.

What the function is
--------------------
Observed: 0x23722e0 has one caller, 0x2db8650 (call at 0x2db86f3), the registered L1Map<u64, SSOV2>::entry window of
RE-008-node115-l1map-entry-global-layouts. That packet's own build names the callee at this call as
<Vec<T> as SpecFromIter<T, I>>::from_iter for the demotion in L1Map::demote_if_small
(src/node115-base/src/l1_map.rs: Self::Small(std::mem::take(tree).into_iter().collect())), but its compiled instance
is 800 B against the node's 875 B.

Built: probe.rs repeats the RE-008 jem allocator module and the two L1Map<u64, SSOV2>::entry users, defines SSOV2
in the crate itself, and adds four company users of the same std generics (co_a, co_b: two more BTreeMap -> VecDeque
collects; co_c: Vec<u32>::push; co_d: Vec<[u8; 3]>::reserve). Built as a cdylib with ThinLTO at 4 codegen units,
the from_iter instance is 875 B and equals the node FDE outside relocation fields.

Why the earlier build missed (from the controls in offline.log and the scratch diffs behind them):
- at 16 codegen units (the RE-008 recipe) the instance is 800 B. The node inlines <btree_map::IntoIter as Drop>::drop
  in the landing pad that drops the source iterator when allocation fails; that needs the btree map drop code in the
  same unit as from_iter. At 1 unit the instance is inlined into entry and not emitted.
- at 4 units without co_c/co_d the instance is 875 B but differs in 121 bytes: RawVecInner::do_reserve_and_handle
  has only one element layout in the unit, so its layout argument is constant-propagated and the node's
  'mov r8d, 0x78' is missing. A second and third element layout (co_c, co_d) keep the argument, as in the node,
  where many Vec instances share that helper.
Inferred, not proved: the node crate's partition places these std generics together for its own reasons; the unit
count and company here reproduce the effect, not the node's real partition.

Inferred: rows are 120 bytes (u64 key, 112-byte value); SSOV2 = (String, String, Option<String>, Vec<String>,
[u64; 2]) is RE-008's layout stand-in, and the value drop 0x2437680 is the node's drop for that value. The code is
std alloc code instantiated for foundation, so the window carries component foundation with dependency rust-alloc.

Relocations (checked by verify.py)
----------------------------------
- six local callees reach exact node FDE starts: drop Vec<(u64, V)> 0x22f9da0, RawVecInner::do_reserve_and_handle
  0x231e050, drop of the IntoIter DropGuard 0x2432780, drop V 0x2437680, IntoIter::dying_next 0x2450800,
  <IntoIter as Drop>::drop 0x2483170 (each compiled symbol reaches one node target);
- four GOT fields reach R_X86_64_RELATIVE slots that point at FDE starts: _rjem_malloc 0x64df480 and the
  documented allocator slot, raw_vec::handle_error 0x64df498, panicking::panic_in_cleanup 0x64df4c0;
- _Unwind_Resume reaches its PLT stub 0x63f0a50.
The fields are masked in the comparison; the compiled object leaves them for the linker. No values decoded from the
target are written into the compiled bytes. The callee names are the compiled symbols; their node bodies are not
compared here.

Reproduce
---------
From the repository root (rustc 1.95.0, Python 3 with pyelftools):

    python3 research/work-items/RE-001-node115-l1map-demote-collect-ssov2/verify.py           (replay)
    python3 research/work-items/RE-001-node115-l1map-demote-collect-ssov2/verify.py --build   (rebuild and compare)
    python3 tools/run_tests.py --only tests/test_l1map_demote_collect_115.py

offline.log is the raw output of verify.py --write (build, comparison, relocation bindings, caller, controls).
register.py writes research/byte-windows/dep-rust-alloc-l1map-demote-collect.json and pins the evidence digests in
research/byte-windows.json.

Open
----
The same recipe does not yet reproduce the sibling demotion collects 0x237a1c0 (825 B), 0x2383a90 (792 B) and the
promotion collect 0x2373ea0 (521 B): with other value types the unit partition changes. The real value type and
unwind records are open.
