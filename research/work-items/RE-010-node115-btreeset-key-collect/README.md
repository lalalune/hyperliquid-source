# RE-010: dex-registry key-set collect (try_process into BTreeSet)

Component dex-registry (callers 0x2c472c0, 0x55ac680, 0x55ac2e0, owner leads in RE-001 owners.tsv), issue 3919
(exchange part p01). Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static comparison.

Three complete FDEs, 1,086 bytes, all newly registered (no window covered these extents on main before).
They are the standard library function core::iter::adapters::try_process instantiated for the node types,
so they are tagged rust-core and are not first-party credit.

| Function | Direct copy | Timed copies | Bytes each |
|---|---|---|---:|
| try_process for collect::<Result<BTreeSet<Key>, Error>>() | 0x2784e50 | 0x50f9920, 0x50fb0e0 | 362 |

## Observations

- Each copy writes the Ok tag 0x1a2 into a 112-byte residual, copies the 48-byte source iterator to +0x20,
  stores the residual pointer at +0x50 and calls BTreeSet::from_iter of the GenericShunt
  (0x22b9fe0; 0x53497f0 and 0x5347b00 in the two timed copies).
- Ok: the three-word set is returned after the 0x1a2 tag. Error: the 112-byte error is moved out, then the
  partly built set is consumed in place by calling IntoIter::dying_next (0x2444c50; 0x51e1590 timed) until it
  returns None. No key drop is called. The cleanup pad drops the residual (0x277e390; 0x50f0280 timed) unless it
  holds 0x1a2, then _Unwind_Resume; panic_in_cleanup through its GOT slot.
- dying_next 0x2444c50 reads leaf length at +0x62 and edges from +0x68, so leaves hold 11 slots of 8 bytes.
- The GenericShunt step of the direct copy, 0x2706300 (498 B, not compared), reads a u32 per item from a
  vec::IntoIter (cursor at +8, end at +0x18 of the iterator) and passes it with two tables of a captured state
  (+0x90 and +0x7c0) to the resolver called through GOT slot 0x64e5b38 (the resolver of
  RE-010-node115-asset-key-try-fold); it then compares a second captured value.
- Every copy has exactly one caller. 0x2784e50 is called from 0x2c472c0, 0x50f9920 from 0x55ac680 and
  0x50fb0e0 from 0x55ac2e0.

## Inferences

- The key is 8 bytes with no drop glue (u64 here). A map with key and value of 8 bytes together would give the
  same leaf; these bytes do not tell them apart.
- The source iterator has a niche in its first word: with a niche-free 48-byte iterator rustc places the
  residual reference first in the GenericShunt (stack layout differs; observed in a probe build of this source,
  not kept). Here it is NonZeroU64 plus five words that forward to an external step. From the step above the
  real iterator is most likely Map<vec::IntoIter<u32>, closure> with two captured references (32 + 16 bytes, the
  niche being the IntoIter buffer pointer); that type is not built here.
- The two timed copies call different BTreeSet::from_iter instances, so their iterators are two types
  (Keys and KeysB here).
- Build device: set_to_vec (a second consumer of the set IntoIter) keeps dying_next out of line. Without it
  rustc inlines dying_next into BTreeMap::drop and try_process calls that drop instead (an earlier probe, not
  kept). It is not a claim about node code.
- The Error type is the 112-byte stand-in of RE-010-node115-asset-key-try-fold. Its real variants are not known.
- All type, field and function names are chosen here.

## What is compared

- Every function has the exact FDE extent. With each operand placed at its stated address, all 1,086 bytes
  equal the node (the raw-equal counts in offline.log are before placement).
- Operands: callees must be FDE starts. panic_in_cleanup is checked through its GOT slot and relative
  relocation, _Unwind_Resume through its PLT stub. Within one build a callee symbol stands for one address
  only, and one rebuilt instance for one start only.
- CIE, CFI and the exception table of each function equal the node.
- tests/test_dex_registry_btreeset_key_collect_115.py: one-bit flips of every body byte, changed CFI/LSDA and
  swapped operand plans (the other timed copy, the direct copy) all fail.

## Not compared

- BTreeSet::from_iter 0x22b9fe0 / 0x53497f0 / 0x5347b00 (932 B each) and the callers 0x2c472c0, 0x55ac680,
  0x55ac2e0 (913 B each).

## Build

rustc 1.95.0 --emit=obj, codegen units 16, thin LTO, overflow checks on, prefixed jemalloc (harness of
RE-010-node115-end-block-caller). --cfg direct and --cfg timed give the two builds. verify.py --rebuild
recompiles and checks that records.json and rebuilt.hex are unchanged.
