# RE-009 #3910 · What does the checkpoint consumer at 0x38c3240 commit?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

The [storage inventory](../RE-009-node115-storage-mapped-inventory/inventory.tsv)
lists this function as a bracketed residual. The observed caller and all four
checkpoint mutation calls support the [EVM attribution](../RE-011-node115-evm-function-ownership/README.md)
for this particular lead. The best supported interpretation is a first-party
`evm` database adapter implementing revm's `DatabaseCommit::commit`. The crate,
symbol and source spelling remain inferred. No window or gate change.

## Reproduce

From the repository root on Linux AMD64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU ar and Rust 1.95.0. Cargo needs the selected packages
in [Cargo.lock](Cargo.lock) cached locally. The verifier stages a standalone
comparison library in two temporary directories, reusing the pinned allocator
prefix from the [root drop probe](../RE-009-node115-abci-root-node-drop/probe.rs).
It builds one job at a time, then reads the compiler objects and captured ELF
as data. There is no native execution of either body.

```sh
p=research/work-items/RE-009-i3910-checkpoint-consumer
python3 -B "$p/check_commit.py" > work/checkpoint-consumer.log
diff -u "$p/offline.log" work/checkpoint-consumer.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x38c3240 --stop-address=0x38c3a91 artifacts/node/115/hl-node
```

The first recording used `--record`. [offline.log](offline.log) gives exact
versions, flags, digests, operands, helper checks, cases and failures.
[records.json](records.json) retains all object relocations and raw
difference offsets, both frames and decoded exception tables.

## Evidence

All coordinates below are ELF virtual addresses, with ends exclusive.
The .text FDE [`0x38c3240..0x38c3a91`](target.asm) appears in the unwind
index, decodes through all 2,129 bytes and has 428 instructions.
A .text search for E8/E9 rel32 transfers to the entry and FF15/FF25 RIP
transfers to its one RELATIVE GOT slot finds one caller after decoding
candidate instructions from their enclosing FDEs. Register-indirect transfers
and other ways to form addresses remain outside this search.

* The block builders call through `0x64e6e38` at `0x29a7bb2`, `0x5602f4a`
  and `0x5606fa2`. Its RELATIVE addend `0x433e7a0` names the caller. Rust
  Locations there point to revm-handler pre_execution.rs line 296 and
  post_execution.rs line 90. The call at `0x43430d8` uses slot `0x64e9538`
  with addend `0x38c3240`. The only Location checked inside the consumer
  itself is std sync/once.rs line 219 column 20.
* The outer consuming iterator walks 16 control bytes per group, moves
  168-byte entries and copies the 144-byte payload at +24. The byte at
  payload +140 is tested first for mask 4, then for mask 2. The pinned
  revm types bind these to touched and self-destructed. An untouched
  account takes the drop path regardless of the second bit.
* A touched self-destructed account checks the word at `0x64f01d8`. When
  nonzero it calls Once through `0x64df9f0` with a reference to the lazy
  object at `0x64f01c0`. Its RELATIVE initializer is `0x1568de0`. The call
  at `0x38c34f9` removes the account. The call at `0x38c352a` passes a copy
  of the 20-byte address and length 20 to the prefix eraser on DB +0x1210.
* Other touched accounts call through `0x64e9530` at `0x38c33ed`. Its
  addend `0x38c2a40` reaches the pinned read, bytecode and account updates,
  and both account and prefix deletion helpers. The caller checks the
  returned 72-byte record. A zero 32-byte balance, zero trailing u64 nonce
  and exact empty-code hash at +32 together bypass slot mutations. The
  two 16-byte literals at `0x4537f0` and `0x452020` concatenate to
  `KECCAK_EMPTY`. A zero hash fails this comparison.
* The inner iterator walks 104-byte entries. Equal original and present
  32-byte words skip the write. A changed value of zero selects removal
  at `0x38c364d`. Other changes pass the present word to the update at
  `0x38c3809`. The 56-byte key holds the raw index at +0 and the address
  at +32. The four mutation helpers are rechecked against the published
  [erase](../RE-009-i3923-abci-lthash-erase/) and [update](../RE-009-i3923-abci-lthash-update/)
  compiler sections and every recorded external destination.

## Implementation and comparison

[src.rs](src.rs) uses the real revm-database-interface 41.0.0 trait,
revm-state 41.0.0 types and alloy-primitives 1.6.1. The storage table
prefixes, owned account hook and lazy value are ABI models. Local forwarding
functions model direct calls. An additional slice caller preserves the
prefix length argument. This comparison library has no production link.

| Observation | Node #115 | Independent Rust |
| --- | ---: | ---: |
| Whole body | 2,129 bytes | 2,141 bytes |
| Instructions | 428 | 423 |
| External code and data fields | 35 | 33 |
| Stack reservation | 0x348 | 0x388 |
| LSDA call-site rows | 12 | 11 |
| Instructions visited across all cases | 425 | 420 |

Two clean builds produced identical objects. The unmodified [body.bin](body.bin)
and [compiler disassembly](compiler.asm) retain the object's zero displacement
fields. Only 342 positions in the common 2,129-byte prefix agree. The compiler
adds 12 bytes in total. Unequal extents preclude a common relocation mask.
The object copies AccountInfo before the helper call and splits the inner
entry move. It shares a storage free and a cleanup panic site where the target
has separate calls at `0x38c38c2` and `0x38c39fd`. Removing only these two
sites from the list of target roles yields the same external role order.
The CIE and personality agree. The range, CFA program and LSDA differ.

[events.py](events.py) uses the repository's offline `x86_115` interpreter
with separate sections. For the compiler only, the verifier applies the
object's 33 relocations at synthetic addresses and decodes each destination.
It checks constants, lazy bytes, vtable layout and the Once Location against
the target. No compiled helper body is substituted into the capture.
Hooks check account inputs, supply a distinct return value, observe mutation
arguments, and track modeled allocations and strong counts.

Both bodies pass 117 return cases and 11 synthetic exception cases. These
cover empty and reserved maps, sparse groups, address prefixes, changed
and unchanged slots, each byte position of balances, hashes, nonces and
stored words, and both last and shared Arc counts. Two deliberately invalid
niche markers exercise the decoded machine branches only. For exceptions,
the harness injects a transfer to each selected call's own LSDA landing pad
and follows cleanup to resume or panic-in-cleanup. These checks visit every
instruction except three alignment NOPs in each section. All eight semantic
mutations are detected. Flipping a displacement bit at each of the 35 target
fields also changes its checked destination.

## Limits

The scenarios establish bounded call behavior under explicit external
contracts. They leave actual helper effects, exception feasibility, vtable
method identity, private layouts beyond the accesses, code generation, final
placement and whole-node identity open. The slot names of the two iterator
destructors follow the landing pads and observed arguments. Their monomorphized
types remain inferred. No additional bytes are claimed for previously matched
helpers. Which compiler boundary forwards the original AccountInfo at
`rsp+0x2e0` while retaining the separate storage cleanup?
