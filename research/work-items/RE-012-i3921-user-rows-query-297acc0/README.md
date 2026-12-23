RE-012 / 3921: subAccounts reader 0x297acc0 (unmatched same-extent candidate)
=============================================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: PARTIAL. The complete FDE 0x297acc0..0x297ae87 (455 B) is compared with a rebuilt function of the same
  length: 427 raw-equal bytes, 24 relocation bytes, 4 other differing bytes (offsets 32, 34, 40, 42). The 4 bytes
  are the ModRM and displacement bytes of two 16-byte stores of the query copy that come out in the other order
  (node stores rsp+0x90 then rsp+0x80; the rebuild stores rsp+0x80 then rsp+0x90). Registered as an
  unmatched same-extent candidate, component info-api. Not a match; no gate change.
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

Not solved
----------

- The store order of the 48-byte copy. Tried without effect here and in earlier runs: repr(Rust) query, an extra
  u32 or bool field (variants/extra-u32-field.rs), a newtype address, destructuring, ptr::read, rlib codegen units
  1 to 16.

Reproduction
------------

```sh
python3 -B research/work-items/RE-012-i3921-user-rows-query-297acc0/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_i3921_user_rows_query_297acc0_115.py
```
