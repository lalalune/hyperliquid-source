RE-012 / 3921: subAccounts reader 0x297acc0 and row builder 0x2cfa630 (relocation-qualified matches)
====================================================================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: MATCH (relocation-qualified). The complete FDE 0x297acc0..0x297ae87 (455 B) is compared with a rebuilt
  function of the same length: 431 raw-equal bytes, 24 relocation bytes, 0 other differences. Registered in
  research/byte-windows/fp-info-api-user-rows-query-297acc0.json, component info-api. The types are layout stand-ins
  (see Inferred), so this is a codegen match of the reader, not a recovery of the real type names. No gate change.
- Second claim (2026-12-24): MATCH (relocation-qualified) for the per-row builder 0x2cfa630..0x2cfa7f2 (450 B, one
  FDE, the only direct call is 0x234e54c inside the row collector 0x234e4a0): 415 raw-equal bytes, 36 relocation
  bytes, 0 other differences. Registered in research/byte-windows/info-api-3921-dec24.json (source offset 455 in
  bodies.bin). Its callees map one to one: clearinghouse-state builder 0x2b91f90, spot-state builder 0x296a390,
  reply destructor 0x2e021a0 (landing pad), _rjem_malloc, memcpy, handle_error and _rjem_sdallocx GOT slots.
- History: the first registration (aa05ad46b1) had 4 differing bytes: two 16-byte stores of the query copy in the
  other order. Fixed 2026-12-24, see "Store order" below.
- Every number comes from verify.py; offline.log is the recorded run (generate, rebuild in an empty directory,
  8 negative controls, and the scratch variants with their instruction-text ratios).

Observed (static disassembly of node 115)
-----------------------------------------

- Callers: direct calls at 0x2a4b744 and 0x2a4bb3c (verify.py checks both sites). Owner per
  RE-001-node115-function-owners owners.tsv: lead info-api (inventory); RE-012-i3921-info-api-ownership-subaccount-rows
  places it in the subAccounts family.
- Arguments: result pointer, a 48-byte query passed by pointer (String cap/ptr/len at +0/+8/+0x10, 20-byte user
  at +0x18), the state pointer. The query is copied to rsp+0x70 first.
- A name longer than 100 bytes writes tag 0x158 at result +0 and the address of the stack copy at result +8,
  frees the name and returns. No length is stored.
- Otherwise the DEX is looked up through GOT slot 0x64e6a68 with state +0x1330 and the name (lookup tag 0x1a2 is
  success; other tags copy the 112-byte error). The user is copied from the ORIGINAL query pointer and looked up with
  a direct call to 0x4716880 (state +0x47c8). A miss returns Ok(None) (cap word 0x8000000000000000). A hit
  collects the 64-byte rows through 0x234e4a0 (SpecFromIterNested::from_iter, captures row begin/end, DEX, state)
  into Ok(Some(Vec)). The name is freed through _rjem_sdallocx (GOT 0x64df4a0) on every exit and in the landing pad.

Inferred (model, harness/state.rs)
----------------------------------

- The store of the stack address at +8 on the TooLong path is explained without any pointer in the error:
  a name check returning Result<&String, Error> with a unit TooLong variant (tag 344) whose join point LLVM sees
  after inlining. The Ok payload (&query.dex) and the undefined Err payload merge into one store, and the copied
  query keeps its address. This needs the check to be inlined by LLVM and not by the MIR inliner: in the model the
  reader is generic over the query type (rows<Q: Named + Copyless>), so the trait calls cannot be resolved before
  monomorphization. variants/valid-fn.rs (a plain fn, MIR-inlined) gives 0.562; the same file with the diagnostic
  -Zinline-mir=no gives the stack copy and the +8 store (0.654, other differences from its plain user copy).
- The user is read through a trait method returning a reference and copied at the call ({ *q.user() }); returning
  it by value (variants/user-by-value.rs) moves one lea (0.981).
- Types are stand-ins with the observed layout (State, Dex, Users, Item, Out, Spot, Reply, Position). The real
  query type, trait and error enum are unknown.

Row builder 0x2cfa630 (solved 2026-12-24)
-----------------------------------------

- Observed: the row clones the name (malloc + memcpy), copies the 20-byte user to the stack and calls 0x2b91f90
  (out, &user, dex, &Scope::State(state), false), copies it again and calls 0x296a390 (out, &user, state, true),
  then stores name (+0xa8), user (+0x130), master (+0x144), the 0x70-byte clearinghouse state (+0xc0) and finally
  memcpys the 0xa8-byte spot state to +0. A failing allocation, or an unwind from the first call, frees the name;
  an unwind from the second call drops the clearinghouse state first.
- Two source facts were needed, both found by editing the post-LTO IR and running it through variants/llc.py:
  1. The user address is computed once in the entry block (`lea rbp,[r12+0x18]` before the first copy): the
     source binds `let user = i.user;` before cloning the name.
  2. The user is stored right after the name. That is the field order of the aggregate, so the row type is
     declared `{ name, sub_account_user, master, clearinghouse_state, spot }` (repr(Rust)) and rustc moves the
     spot state to offset 0. With stand-in types rustc only does that when the spot state has the largest niche
     of the row; the model gives it a `#[repr(u64)]` one-variant field (`Kind`). The real field that carries that
     niche is not known; the offsets are pinned by a const assertion. Of the 120 orders of the struct literal, 25
     compile to the node's bytes once the declaration is right; the harness writes the declaration order.
- Not matched: the collector 0x234e4a0 itself (333 B). Two differences remain: the element destructor of the
  node may unwind (its Vec<Row> drop at 0x2313690 calls 0x2329000, which calls the out-of-line spot-state drop
  0x2314660, so the node has a terminate pad the model lacks), and the count lives in r13 instead of rbp
  across the allocation. A spot-state field with an extern Drop gives the terminate pad but not the register.
- The same two-instruction difference appears in the sibling collector 0x236be20 (64-byte rows to 0x110-byte rows
  through 0x2cfa800, one captured state pointer; a scratch model gives 0.952). In both, an IR edit of the post-LTO
  module closes it completely: the node's IR joins the allocation pointer and the dangling pointer with a `ptr`
  phi, while rustc 1.95.0 here produces an `i64` phi (`ptrtoint` after the malloc), because SROA types the
  merged Result<RawVecInner, TryReserveError> slot as an integer. Replacing that phi with a ptr phi alone gives
  the node's instruction text for 0x236be20. Which source or build difference makes the node's slot a pointer is
  open (tried: opt-level 3, rlib codegen units 1/4/16, branch weights, alloc return attributes).

Store order (solved 2026-12-24)
-------------------------------

- The node stores the query copy as rsp+0x90, rsp+0x80, rsp+0x70; the earlier model (`let name = q.name()?;` then
  `lookup(&s.dexes, name)?`) stored rsp+0x80 first. The order is fixed in SelectionDAG (the same with
  -enable-misched=false). Cause, found by editing the post-LTO IR and running rustc's own LLVM 22 code generator on it
  (variants/llc.py, through the C API of the toolchain's libLLVM): when the length load directly follows the memcpy,
  the DAG combiner rechains it to the one store it overlaps (offset 16), which then comes first. With
  `llvm.lifetime.start` of the 112-byte lookup result between the memcpy and the load (or an atomic load, or any
  other chained node), the load keeps the full chain and the stores keep the node order. The IR edit alone gave the
  node's instruction text for the whole function.
- Source that does this: the name check written as the lookup's argument,
  `let d = unsafe { lookup(&s.dexes, q.name()?) }?;`. The outer call's result temporary becomes live before its
  argument is evaluated, so its lifetime starts before the length check. harness/state.rs uses this form.
- Tried without effect before (earlier runs): repr(Rust) query, an extra u32 or bool field
  (variants/extra-u32-field.rs), a newtype address, destructuring, ptr::read, rlib codegen units 1 to 16. The
  variants/*.rs files keep the old two-statement form.

Reproduction
------------

```sh
python3 -B research/work-items/RE-012-i3921-user-rows-query-297acc0/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_i3921_user_rows_query_297acc0_115.py
```
