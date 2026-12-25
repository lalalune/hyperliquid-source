# RE-007 #3920 · HIP-3 user action dispatch in three DEX registry handlers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `60f37a3dbb139b1a97a439870818732b3143ad35`. All addresses
are linked ELF virtual addresses. Static analysis only.

## Question and result

Which internal actions reach the existing user switch and the two adjacent
flag writers, and what does the caller return? Previously the switch crate
exposed only the enable/disable operation. The change in
`src/node115-dex-registry-user-switch/src/main.rs` adds the three-way
dispatch on an already resolved row, the flag updates and the outer reply.
It uses the crate's existing base map and allocator. No new dependencies.

## Observations

The three 4040-byte FDEs share the following call sites. Columns are indexed
by the low part of the negative action word after XOR with bit 63.
The registry column is relative to incoming RSI.

| FDE | registry | 0 switch | 1 byte 1 | 2 byte 0 |
| --- | --- | --- | --- | --- |
| 0x2c4d2f0 | +0x7c0 | 0x2c4d884 | 0x2c4d853 | 0x2c4d822 |
| 0x55b8420 | +0x7c0 | 0x55b89b4 | 0x55b8983 | 0x55b8952 |
| 0x55b93f0 | +0x1330 | 0x55b9984 | 0x55b9953 | 0x55b9922 |

These are FF 15 instruction starts. The six flag addresses in
[the earlier flag packet](../RE-001-i3920-dexreg-user-flags/README.md)
point two bytes later at the displacement operands.

* R15 holds incoming R8. FDE +0x211..+0x229 copies action bytes
  [0x58,0x6c) to stack +0x130 in 4- and 16-byte pieces. At +0x487 the
  first 16 bytes go to stack +0x150. The word at +0x150 selects the
  branch. Nonnegative words select 5. Negative words use the XOR result.
  The earlier AL predicate is saved separately and tested at +0x5fd
  only after these three cases have branched away.
* Each case loads the boolean from stack +0x158 before the row call
  through 0x64e6ad8. RSI comes from the looked-up record's +0x50.
  The helper at 0x446b3f0 checks the unsigned index against registry
  +0x10 and returns [registry+8] + index * 0x510 in RAX on success.
  Each writer gets this pointer in RSI, the key in RDX by reference,
  the saved byte in ECX and result storage in RDI.
* The RELATIVE slots 0x64e7c98, 0x64e7c90 and 0x64e7c88 resolve respectively
  to 0x448cd50, 0x448d3b0 and 0x448d1f0. The last two reject a missing
  or disabled entry (0x19d), testing byte zero against 2 before the
  stores at 0x448d54a and 0x448d38a. Both reject absent maps or Main
  rows (0x19e). The [switch](../RE-007-i3916-dex-user-switch/README.md)
  retains the key on disable, so reactivation still works at capacity.
* At +0x59a the handlers compare the inner u16 with 0x1a2. Success writes
  outer byte 0x0e. Failure copies seven 16-byte blocks to output +0x10
  through +0x7f and writes 0x0f. Both converge at +0x94e.

## Proof and replay

From the repository root with work/ present, Python 3.12.14, pyelftools
0.33, Capstone 5.0.7 (x86-64 Intel), Rust 1.95.0 and native build tools.
Initial focused inspection used GNU objdump 2.47.20260726 -Mintel -d with
the FDE start and exclusive stop addresses. The verifier reads the
PC-relative FDE start and length from .eh_frame and follows RIP-relative
call operands via .rela.dyn.

```sh
p=research/work-items/RE-007-node115-later24-dex-registry-615-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
sha256sum -c "$p/MANIFEST.sha256"
```

The verifier runs locked offline Cargo workspace tests with one job and
prints sorted test names. On the isolated worker the same crate and two
archived witness pairs were copied under work/ with read-only dependency
and artifact links. Native macOS arm64 tests cover both map forms, flag
order, key suffix, inactive entries, invalid rows, other words and capacity.
The 15 independent in-memory flips change registry displacement, branch
condition, bool offset, writer slot or failure tag in each handler. Each
must fail the local decoder independently of the whole-file digest.

[Raw results](offline.log) compare the archived Rust objects against fresh
ELF slices, checking both SHA-256 values and computing all differences.
Only four bytes per listed relocation offset are excluded. The switch
matches 792/822 raw and 790/790 outside relocations. Each flag writer
matches 434/444 raw and 432/432 outside. These are three existing witnesses,
zero new identity windows. No caller bytes are masked.

## Inferences and limits

The API models initialized internal snapshots with canonical booleans
and a valid selected row. None means dispatch continues elsewhere.
Names, tuple interpretation and reply types are inferred. The Rust reply
preserves the error semantically without recreating its full storage.
The flag meanings, enclosing state types, lookup failure paths, other
actions, cleanup and full caller code generation remain open. A next
step is to trace the action producer to bind the flag names. No new
helper equivalence, whole-node identity or progress gate is claimed.

## Integrated replay

On 182798e7465d540736ff1f8a537a903de3e64e24 the workspace also runs selector
and user lookup tests added to this crate. The integrated offline.log retains all 6 original
passing tests and adds 9 passing tests. Static output agrees byte for byte
with worker.log. Two runs of the verification command reproduced this
integrated output. Target digest and comparison inputs are unchanged.

The Linux x86-64 check in linux.log ran the following commands in an
offline container with Rust 1.95.0. Both builds used the integrated
source, Cargo inputs and original comparison program. The additional
integration tests arrived separately and ran in the macOS replay.

    python3 -B tests/test_dex_user_switch_115.py
    python3 -B -u research/work-items/RE-007-i3916-dex-user-switch/verify.py

All four prior tests passed. Two clean builds retained 792 of 822 raw
bytes and 790 of 790 bytes outside eight relocation fields. The
original main.rs is also retained by digest in the earlier packet.
These results cover the existing switch body. Its three callers have
separate static dispatch evidence and tests here.
