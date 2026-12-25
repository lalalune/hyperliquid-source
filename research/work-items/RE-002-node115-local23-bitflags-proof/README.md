# RE-002 #3929 · bitflags at the node #115 account creation rollback

Component evm, dependency vendored-crates. Linux x86-64
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assigned base `ba5a3c6178520cae7e6bfb38ef0ab7b28779f0e8`. Read-only checkout
first observed at `e078ebe07669944f073acb96b47e45d7e5b8145d`. Git diff between
those revisions was empty for the two vendor trees, revert catalogue and
revert packet used here.

## Finding

The tag 7 history byte records whether bit 0 was **absent**. Rollback
always clears bit 7. A later tag 2 has a separate exception that can
leave bit 2 set. For an incoming byte s, successful lookups and just
these records replayed in reverse, the result is `s & 0x7f`, with
`0x04` additionally set for spec >= 3 and 20-byte address 0x03
(19 leading zeros). For example, 0x81 becomes 0x01 ordinarily and
0x05 at that exception. This is a conditional byte transformation.
Reachability of every input, particularly a pre-existing high bit,
is unknown.

RE-021-journal-account-ops-115 identified the writer and checkpoint loop.
RE-002-node115-revm-journal-entry-revert matched the applier. This check
joins their record layouts across the indirect call, places three rebuilt
relocations and tests the combined status transformation against both
licensed macro implementations.

## Observations in ELF virtual addresses

* In 0x43234e0 the call at 0x4323542 looks up the address in state+0xc8.
  On the non-null, zero-nonce creation path R15 holds the account.
  0x43235b9 reads byte +0x8c. AL gains 0x81 while R13B retains
  `(~old) & 1`. The 0x58-byte record has tag 7, key at +1..+20
  inclusive and R13B at +0x15. A clear 0x04 at 0x4323646 causes
  tag 2 with the same key to be appended and 0x04 set. This examines
  the paths with vector space available.
* The later carry branch 0x43236f5 reaches 0x43237f4 and the call at
  0x43237fc to 0x4322f30. The earlier call at 0x4323593 precedes
  these writes. The loop starts at the last entry, steps back 0x58
  and stops on tag 12 or the checkpoint bound. RBP = RSP+0x31,
  so the second 16-byte payload load from R13+0x11 stored at RBP+0x10
  preserves the saved byte at RDI+0x15, where RDI = RSP+0x30.
  RSI points to state+0xc8. CL receives unsigned state[0x126] >= 3.
  RBX loaded at 0x4322fe5 resolves via R_X86_64_RELATIVE at 0x64e6d68
  to 0x5be3400 for the call at 0x4323047.
* Signed offsets relative to 0x942248 select tag 2 at 0x5be358e and
  tag 7 at 0x5be361d. For tag 2 with CL set, XOR of the final LE dword
  with 0x03000000 followed by OR with both preceding qwords skips
  the lookup on zero. Otherwise 0x5be35d0 clears 0x04. Tag 7 loads
  EBP from +0x15 before lookup, then ANDs account+0x8c with
  `saved ^ 0x7f` and zeros the qword at +0x68. Both lookups go to
  0x5be2230. Their null paths reference relocated revm-context-interface
  journaled_state/entry.rs locations 326:41 and 384:60 respectively.
* offline.log gives raw slices by start VA, FDE ranges from pcrel
  sdata4 headers, and hashes. The prior TLS-relaxed source body and
  actual target were independently hashed and compared using
  research/byte-windows/dep-vendored-revm-journal-entry-revert.json
  and the referenced records.json. Of 1,865 bytes, 1,665 agree raw.
  All 200 differences lie within the 236 recorded relocation bytes.
  The table PC32 and two lookup PLT32 fields equal S − 4 − P using
  the observed destinations. The other 56 fields remain masked.
  No new body coverage, full unwind analysis or rebuild is claimed.

## Dependency inference and replay

The prior revert harness lock links revm-context-interface 41.0.0 to
revm-state 41.0.0 to bitflags 2.13.2. Its bitflags package checksum
agrees with the independent node115-l1-block-number-precompile vendor
metadata. That component's lock also lists bitflags under proptest.
The node115-db vendor tree includes 1.3.2 and a bindgen manifest
requesting 1.x. These are comparison inputs only. The ELF has no
observed bitflags path in the vendor inventory. The inferred names
CREATED, LOCAL and TOUCHED describe roles. No macro expansion identity,
unique version, feature set or target Cargo edge follows from the masks.

From the repository root with work/ present, Python 3.11+, pyelftools,
Capstone 5 and native rustc with a linker:

```sh
python3 -B research/work-items/RE-002-node115-local23-bitflags-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-bitflags-proof/offline.log work/recheck
(cd research/work-items/RE-002-node115-local23-bitflags-proof && shasum -a 256 -c MANIFEST.sha256)
```

Tested on macOS arm64 with Python 3.12.14, pyelftools 0.33, Capstone
5.0.7 and rustc 1.100.0. A temporary root under work/ supplied the
prior packet files missing from the isolated workspace. Only native
probe.rs runs, linked separately against each library built directly
with rustc, manifest edition, no optional features. The oracle uses
contains, insert and remove (1.3.2 src/lib.rs and 2.13.2 src/public.rs).
OTHER admits all unrelated bits. The Python side models the reviewed
instructions using decoded immediates. It does not execute node code.

Both oracles agree on 512 rows. Each agrees on 206,080 modeled cases
(256 bytes × 5 spec values × address 3 and its 160 single-bit neighbours),
including 384 skipped touch undos. Flipping bit zero in the decoded
0x5be3646 XOR immediate after authentication breaks every case.
Excluded are growth, missing accounts, other mutations, balance and
nonce semantics, and runtime validation. No gate change. A remaining
question is whether any retained bitflags formatter or parser call
can distinguish the versions where these inlined operations cannot.
