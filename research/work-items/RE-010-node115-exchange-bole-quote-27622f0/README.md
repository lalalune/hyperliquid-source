# RE-010 #3919: quote on a user's bole, then the hold check, 0x27622f0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`.

Question: which source gives the complete FDE [0x27622f0,0x2762566)?

Result: **630 bytes, 592 raw equal, 590 of 590 outside 10 relocation fields.**

## Observations

* The request (0x60 bytes) holds an optional limit, the operation, the clearinghouse, the reserves, a token, an optional
  bole, a time and the 20-byte user.
* Without a bole in the request the function reads the user's own one (0x369a210).
* It hands bole and request to 0x2bb52a0. A refusal is passed on as it is.
* If the answer holds a raised amount, 0x3bf4fa0 checks user, token and amount against the clearinghouse. If this check
  fails, the answer is dropped and the function returns refusal code 5.
* Otherwise the answer is returned unchanged.

## Inferences

* Names are ours. The refusal is modelled as an enumeration whose variant number is the code in the node.
* The lookup of the bole stands inside the argument list of the call: with a separate `let` before it the build has other
  stack slots and no match.
* What 0x2bb52a0 does is not claimed here.

## What the match depends on

The crate of the function and the crate `base` have 256 codegen units (a non-default setting, given in the row). `settle.rs` and the small functions
at the end of `lookup.rs` are other users of the same types. They keep the drop glue 0x2780be0 a function of its own; without
them it is inlined and the function has 474 bytes. Nothing is claimed about the unit count or the callers in the node.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the
results. The three first-party callees (0x369a210, 0x2bb52a0, 0x3bf4fa0) are stand-ins in this harness: only their boundaries are
modelled. The tree iterator step 0x2444fa0 is `BTreeMap` `IntoIter::dying_next` for the same node sizes on both sides, but the
copies differ (938 bytes in the node, 958 in this build, other block order), so this field rests on the function and the sizes
and not on an equal body. The allocator calls, `memcpy` and `_Unwind_Resume` are imports of the build.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-bole-quote-27622f0
sh $d/build.sh work/bole-quote
python3 -B $d/verify.py --objects work/bole-quote
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_bole_quote_27622f0_115.py
```

Needs rustc 1.95.0 and pyelftools. The crates come from `src/` folders of the harness; the allocator crate declares the jemalloc
calls and is never linked. No node code is run. No gate changes.
