# RE-002 #3929 · Hip3Schema sequence error bindings

Component `vendored-crates`, serde_derive at a dex-registry consumer.
Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository revision `60f37a3dbb139b1a97a439870818732b3143ad35`.
All addresses are ELF virtual addresses before load bias.

## Question and result

Which expectation and formatter do the short-sequence calls in the two
Hip3Schema readers actually use? RE-007-node115-dex-registry-identity-batch-9
already reported the fields and defaults. Its rebuilt object relocations
leave the destination of each LEA and call open. Here all ten call sites
resolve to the same data, vtable and helper, including the two optional
user positions in each reader. This checks 30 previously masked operands
and follows two dynamic relocations. No new coverage or build is claimed.

| Reader range (end exclusive) | Length arguments in code order | Raw differences | Mask bytes |
|---|---|---:|---:|
| 0x17fd2a0..0x17fda09 visit_seq | 0 1 2 3 4 | 136 | 144 |
| 0x1af49d0..0x1af7887 rmp any_inner | 1 2 3 0 4 | 626 | 648 |

The verifier checks both body hashes for each fp-dex-registry window,
compares the prior bodies.bin slices directly with .text and finds zero
differences outside the union of four-byte census relocation fields
(types 2, 4, 9). It linearly decodes both ranges in x86-64 mode and selects
all direct E8 calls to 0x17fbb40. Each pair of RIP-relative LEAs and call
has corresponding PC32, PC32, PLT32 entries with addend -4. It resolves
the signed displacements from the target instruction ends. Other masked
operands remain outside this result.

## Observations and interpretation

* ESI carries the count. In the second reader the zero test at 0x1af560b
  branches to 0x1af64a9. R12D comparisons 1 through 4 fall through on
  equality to the corresponding call blocks. Equality at 5 instead reaches
  0x1af6d21, initializing a word to 8 and zeroing the next 16 bytes.
  In the first reader the end comparison at 0x17fd544 takes the equal
  path through 0x17fd7ef to analogous initialization at 0x17fd80a.
* RDX points to 0x641cf10. Its R_X86_64_RELATIVE addend is 0x5c892b
  and its next word is 33, selecting exactly
  `struct Hip3Schema with 7 elements`. RCX points to 0x641ce90 with
  header (0,16,8) and a RELATIVE relocation at +24 to 0x5c4f180.
* 0x17fbb40 saves RSI, RDX and RCX at stack offsets 8, 16 and 24.
  It pairs the address of the last two words with 0x2d49fb0 and uses
  the template at 0x44a7ff. The adapter loads the pair and jumps via
  slot +24. The resolved method loads the string pointer and length,
  passes them in RSI and RDX and dispatches through the writer's +24
  slot. This agrees with serde_core 1.0.229 src/de/mod.rs in the
  node-runtime vendor tree, specifically invalid_length and Expected
  for &str. The concrete writer destination remains unresolved.

The type and field interpretation assumes the prior harness/l/src/dex.rs
rebuild. In all three independent vendor trees listed in offline.log,
serde_derive src/de.rs counts non-skipped fields for the expectation and
expr_is_missing_seq selects defaults before emitting invalid_length.
This explains why missing positions 3 and 4 still have errors despite
Option types, while the two defaulted fields lack those calls. The three
licensed proc-macro sources share the relevant behavior. This evidence
cannot select a target version, establish original attributes or prove
the target Cargo graph. A distinguishing expansion or independent build
record would be needed. No runtime behavior or whole-ELF equivalence tested.

## Offline replay

Python 3.12.14, Capstone 5.0.7, pyelftools 0.33. Run from repository root
with the prior RE-007 packet present.

```sh
P=research/work-items/RE-002-node115-local23-serde-derive-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

The log includes the raw call blocks, helper, adapters and format bytes.
Three in-memory controls independently substitute the Hip3Limits addend,
change count 4 to 5 and flip bit 4 of a masked descriptor displacement.
All three fail their respective semantic checks after target authentication.
