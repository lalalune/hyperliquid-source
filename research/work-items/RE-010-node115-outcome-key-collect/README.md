# RE-010: BTreeSet key collect (Map::try_fold and Vec::from_iter)

Component exchange (issue 3919, part p01). Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static comparison.

Three complete FDEs, 1,946 bytes, compiled and compared. Two are newly registered here (0x5440dc0, replacing the
exact-copy entry node115-dcopy-5440dc0, and 0x5b78e40: 1,285 bytes). 0x294df30 was already registered from source by
RE-010-i3919-exchange-outcome-fold (node115-i3919-outcome-fold-294df30); this packet reproduces it independently but
does not register it again. They are standard-library code instantiated for node
types, so they are tagged rust-core (Map::try_fold) and rust-alloc (Vec::from_iter) and are not first-party credit.

| Function | Address | Bytes |
|---|---|---:|
| Map<btree_set::Iter<K>, _>::try_fold (direct) | 0x294df30 | 661 |
| Map<btree_set::Iter<K>, _>::try_fold (timed) | 0x5440dc0 | 661 |
| Vec<X>::from_iter over the GenericShunt (timed) | 0x5b78e40 | 624 |

## Observations

- The step calls the BTreeMap Iter::next 0x238a340 (registered, 152-byte keys, zero-sized values) and passes each
  key with one captured pointer (iterator +0x48) to 0x2c5ecb0. That callee has a second caller, 0x2c59960
  (l1/src/exchange/impl_outcome_deploy.rs:221 by owners.tsv), and returns a 112-byte result whose 16-bit tag
  0x1a2 means Ok. The Ok value is 40 bytes: a u64, an f64 and at +0x10 a word whose values 0x8000000000000000
  and 0x8000000000000001 serve as niches (a String or Vec capacity).
- The timed step 0x5440dc0 calls 0x5133fb0, 0x55da010 and drops errors with 0x5630000. It has two callers,
  0x5b78e40 and 0x5b82930, which are byte-identical 624-byte from_iter functions with the same callees.
- The direct from_iter 0x2360b40 (618 bytes, caller 0x2cfb5e0) is not matched: the probe gives 624 bytes that
  differ only in stack-slot sharing (one 16-byte temporary in the node, two here). Codegen units 1, 2, 4, 8,
  32 and 64 were tried; none gives 618.

## Inferences

- The collect is keys.iter().map(|k| { let x = helper(c, k)?; Ok(X { a, b, s }) }).collect::<Result<Vec<X>, Error>>().
  Returning helper(c, k) unchanged gives a 419-byte step; .map(|x| X { .. }) gives 419 too. Only the `?`
  form with a rebuilt X gives 661.
- X is `repr(C)` here as a layout device: rustc otherwise moves the String to offset 0. The node's real type
  is not known (a generic struct with a `?Sized` last field would also keep it at +0x10).
- The Error type is the 112-byte stand-in of RE-010-node115-asset-key-try-fold. Its real variants are not known.
- This source yields one from_iter instance only, so 0x5b82930 is not claimed here.
- Component: the per-key callee is shared with an impl_outcome_deploy.rs function (exchange). All names are
  chosen here.

## What is compared

- Every function has the exact FDE extent. With each operand placed at its stated address, all 1,946 bytes
  equal the node (the raw-equal counts in offline.log are before placement).
- Callees must be FDE starts. GOT slots (_rjem_malloc, handle_error, _rjem_sdallocx) are checked through their
  relative relocations, _Unwind_Resume through its PLT stub. Within one build a callee symbol stands for one
  address only, and one rebuilt instance for one start only.
- CIE, CFI and the exception table of each function equal the node.

## Not compared

- 0x2c5ecb0 / 0x55da010 (the per-key function), 0x2360b40 and 0x5b82930 (see above), the callers.

## Build

rustc 1.95.0 --emit=obj, codegen units 16, thin LTO, overflow checks on, prefixed jemalloc (harness of
RE-010-node115-end-block-caller). The verifier is that of RE-010-node115-clearinghouse-row-collect with new
targets. `verify.py --rebuild` recompiles and checks that records.json and rebuilt.hex are unchanged.
