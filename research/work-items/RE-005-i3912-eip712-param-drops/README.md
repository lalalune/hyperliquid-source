# RE-005-i3912-eip712-param-drops

Issue 3912, target node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The 40 action-wire EIP-712 type builders of RE-005-i3912-eip712-type-builders drop their parameter arrays through
eight array drop functions and one recursive drop of ethabi ParamType. All nine match their exact node 115 FDE
extents, relocation-qualified, in the existing struct-hash-bytes rebuild: 1,324 B.

- drop_in_place of ParamType at 0x44e1fd0, 268 B, newly registered.
- drop_in_place of the array of N (String, ParamType) pairs, 132 B each, for N = 3, 4, 5, 6, 7, 8, 10 and 12.
  The N = 3 copy at 0x44ddd50 was already registered by RE-002-node115-deps-wave-copies and is not credited again.
  The other seven are newly registered.

New: 8 FDEs, 1,192 B. Each array drop is bound to the rebuilt instance with the same N. Node N is read from the loop
counter of that function, and rebuilt N is read from the symbol.

## Attribution

This is compiler drop glue for ethabi types. Following the precedent of the N = 3 copy, the windows are registered
as component foundation, dependency rust-core. They are not credited to action-wire.

## Reproduce

    bash research/work-items/RE-005-i3912-eip712-struct-hash-bytes/build.sh work/i3912/eip712-param-drops-build
    python3 -B research/work-items/RE-005-i3912-eip712-param-drops/verify.py --generate work/i3912/eip712-param-drops-build --self-test

offline.log holds these commands with their output.
