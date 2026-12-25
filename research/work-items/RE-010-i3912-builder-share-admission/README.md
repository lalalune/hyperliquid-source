# RE-010 · #3912 · Order builder share admission

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and scope

Does the function at `0x2d44b30` serialize wire data or validate exchange state?
The direct callers are spot order preparation at `0x2d413f5` (FDE `0x2d40ae0`)
and perpetual order preparation at `0x2d41f54` (FDE `0x2d417c0`). Both pass
a primary address, a slice of fee shares and the exchange. Both subsequently
look up the owner's fee approval. This is a first-party **exchange** function.
The packet and `tests/test_exchange_builder_share_admission.py` are the intended files.
The [existing exchange implementation](../../../src/exchange/src/builder_fees.rs)
and the [earlier fee study](../RE-010-node115-exchange-builder-fees/) provide context.

## Evidence and observations

* The FDE at `0x119cb9c` covers `[0x2d44b30,0x2d44eea)`. Its LSDA starts at
  `0x27b508`. [validate.py](validate.py) checks the entire compiler function,
  source and target CFI programs (allowing trailing alignment NOPs), LSDA bytes,
  call sites, operand destinations and dynamic slots. It uses the generic ELF
  reader from [the earlier order work](../RE-005-i3912-order-type-trigger/).
* [shares.bin](shares.bin) is the unmodified 954-byte compiler section.
  [comparison.json](comparison.json) preserves the masks and raw differences.
  915 bytes agree raw. All 914 bytes outside eight PLT32 and two GOTPCREL
  four-byte operands agree. Every compiler operand is still zero. Both
  16- and 4-codegen-unit builds give this section. Controls reject each of
  954 single-byte bit flips, all ten destination shifts and two bad lengths.
* The success tag is 418. An empty slice succeeds without allocation.
  Above five shares the function returns 317. Otherwise it inserts the primary
  address into a set before iterating over 32-byte records. Each record has
  a u64 at +0 and a 20-byte key at +8. The zero test at `0x2d44bd9`, carry
  from `0x2d44be2`, and total above 100,000 at `0x2d44bfa` lead to 318.
  At `0x2d44bf5` the non-overflow path drops the unused error, consistent
  with eager `ok_or`. A duplicate, including the primary, gives 319. Only a
  newly inserted share reaches `0x2d44d5e`. Absence from both clearinghouse
  and spot user indices gives 320. No final sum equality check occurs.
* [shares.rs](shares.rs) uses the project's 418-tag, 112-byte, align-16
  [error layout model](../RE-007-node115-oracle-decimal/harness/error/src/tags.rs)
  and [user index models](../RE-008-i3928-exchange-user-known-115/harness/src/).
  The callers copy errors through offset +0x6f, including aligned 16-byte
  transfers. The validator alone cannot prove every layout choice. A
  120-byte align-8 error model also produced the same body in exploration.
* Callee comparisons are diagnostics. Both profiles match the 277-byte
  vacant entry insertion and 139-byte map drop outside their object fields.
  The 16-unit profile also matches the 488-byte error cleanup. Its user lookup
  is 456 bytes against 423. The 4-unit profile matches the 423-byte user lookup
  but emits a 479-byte error cleanup. Neither reproduces the 938-byte
  `dying_next` body (766 differing bytes outside relocations). The complete
  validator result does not establish linked callee or whole-node equivalence.

## Reproduction

From the repository root, with the pinned Linux compiler and offline Cargo
dependencies available, run

```sh
p=research/work-items/RE-010-i3912-builder-share-admission
bash "$p/build.sh" work/builder-shares-115
python3 -B "$p/validate.py"
python3 -B -m unittest discover -s tests -p 'test_exchange_builder_share_admission.py'
```

The build uses existing locked dependency graphs, Rust 1.95.0, optimization
level 3, overflow checks and ThinLTO. It compares freshly extracted objects
against committed evidence. The second command only needs the captured
evidence and the pinned ELF. [Offline results](validation.txt) include the
compiler, lockfile digests, comparison and tests.

[The differential](differential.py) compares an independently compiled Rust
fixture reader with static instruction interpretation from the prior fee study.
The model supplies synthetic users, an empty or one-leaf set allocator,
memory transfers and key comparisons. No captured executable runs.
[All 679 distinct inputs](fixtures.json) agree on the status bytes, including
all 20 address byte positions, arithmetic overflow, competing errors,
the size limit and exact sum boundaries. 540 inputs reached the account lookup.
These tests cover the stated inputs and normal returns. Unwinding behavior,
other call contexts, helper graph completion and the full node remain open.
