# RE-010 #3912 · MultiSig precheck bodies

Component `action-wire`. Static Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worktree base `6c07d18afdf60e6e6976350c6d0d39618ef94352`.
The packet and the scoped candidate were also checked with the relevant inputs
and tools from `3ec973d625a1aced38545d4d46000651ed099323`.

## Result

Two complete FDEs match independently compiled Rust outside their call operands.
The retained `precheck.bin` is the original 39,088-byte x86-64 ELF relocatable
member of `libp.rlib`. Its two executable sections each contain one 1,751-byte
STT_FUNC. No operand was filled in and no instruction was rewritten.

| Function | Node virtual address interval | Object file offset | Raw equal | Fixed bytes equal | RELA fields |
| --- | --- | ---: | ---: | ---: | ---: |
| precheck_narrow | [0x4d90ee0, 0x4d915b7) | 23456 | 1699/1751 | 1695/1695 | 14 |
| precheck_wide | [0x4d915c0, 0x4d91c97) | 25248 | 1700/1751 | 1695/1695 | 14 |

`comparison.json` retains every raw difference, the object relocations and
their destination checks, both caller and callee addresses, the control flow
and the unwind comparison. Each relocation is a four-byte call operand with
addend -4, either R_X86_64_PLT32 or R_X86_64_GOTPCREL. Only these fields are
excluded from the fixed-byte count. The raw comparison includes them. The
two unlinked bodies differ only in 13 exchange displacements, each 0xb70
larger in the wide layout. Their admission calls refer to different symbols.

## Binary observations and interpretation

- The 2,450-byte parent FDEs begin at 0x5921e20 and 0x5921480. At +0x21 they
  check tag 0xba at input +0x10. They pass the wrapper from +0x18, the
  21-byte optional vault from +0x150, nonce from +0x148, expiry from +0/+8
  and a copied authenticated address. The calls at 0x5921ea3 and 0x5921503
  reach the narrow and wide bodies respectively. The result tag at +0xb2
  of each caller is compared with 0x1a2.
- In each body the inner pointer is read at wrapper +0x18, the account
  address at +0x20 and outer address at +0x34. A nested action returns
  0x121. Outer mismatch returns 0x12b before the class check. The class
  helper at 0x36c2030 indexes the table at 0x79dd60, with index 20 below
  tag 0x86. Only classes 2 and 3 reach account lookup.
- The narrow state has chain at +0xb9a and accounts at +0x4018. The account
  lookup branches between a sorted deque of 56-byte pairs and a B-tree.
  Missing accounts return 0x123. The L1 map at +0x968 checks zero, one
  or multiple entries. Its singleton key starts at bucket +0x48. A miss
  returns 0x12c. Admission may resolve the outer signer via the alias map
  at +0x3b80. Failure propagates its error. The resolved address must be
  authorized or the result is 0x12b.
- The temporary ordered set starts empty. Counts over ten return 0x158
  with the wrapper address at output +8. Every 72-byte row is passed with
  the inner action, chain, user, outer and a context containing expiry,
  nonce and vault. GOT 0x64e8120 resolves to the opaque helper 0x36c3180.
  Errors propagate through the 112-byte result. An unauthorized row
  returns 0x12d even after earlier rows reached quorum. Duplicates count
  once. The outer signer has no automatic vote. The final unsigned test
  against account +0x18 returns 0x125 below threshold or 0x1a2 with the
  20-byte user at output +2.
- Both 357-instruction bodies have 42 local branches. Ordinary flow reaches
  351 instructions. The remaining six are reached from the two landing
  pads. FDEs 0x12f4674 and 0x12f46c8 share CIE 0x103d604 and personality
  slot 0x64efa28 resolving to 0x5cad7b0. The CIE, CFA program including
  padding, range, personality and all 40 bytes of each LSDA at 0x3760f8
  and 0x376120 agree after resolving record pointers. The protected range
  [0x4ac,0x5f6) lands at +0x6bc, drops the set and resumes through
  0x63f0a50. An exception during that cleanup lands at +0x6d1 and calls
  the panic slot 0x64df4c0.

`probe.rs` adapts the MIT admission probes and partial exchange layout from
[RE-008 batch 2](../RE-008-node115-staking-identity-batch-2/README.md).
The new Rust functions use ordinary collection operations. Field names,
opaque spans and ownership spellings are inferred. The borrowed Cell keeps
separate user reads and `mem::take` moves the validated local into the set.
No wrapper field is modified. The signatures, map value and action payload
use layout stand-ins. The control flow also agrees with the policy in
`src/action-wire/src/user/named/multi_sig.rs`. Production files are unchanged.

## Reproduction

Run from the repository root on Linux x86-64 with Python 3.12 and rustc
1.95.0 (59807616e, LLVM 22.1.2). The verifier uses the checkout's shared
ELF and x86 readers. It reuses the offline dependency builder from RE-008
batch 2, which pins the Rust source trees for equivalent 1.0.2, hashbrown
0.15.4 and indexmap 2.10.0 in the local Cargo registry. No dependency edits,
downloads or Cargo project are required. See `FLAGS` in `verify.py` for the
full rustc invocation options. The probe uses edition 2024, O3, overflow
checks, PIE, four codegen units and LLVM inlinehint threshold 350.

```sh
p=research/work-items/RE-010-i3912-precheck-bodies
python3 -Bu "$p/verify.py" | diff -u "$p/offline.log" -
python3 -BO "$p/verify.py" --static
python3 -B -m unittest discover -s tests -p 'test_action_wire_precheck_bodies_115.py' -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The default command builds in two fresh temporary directories under `work/`.
Both produced ET_REL SHA-256
`9cda3474effbd675182c32b45e91284973bb58441d5655ba1a19f9a159a396cc`.
`--static` reads the retained object without compiling. `--write` additionally
regenerates the packet data and `work/candidate-helper.json` for review.
The scoped coverage reader counted 3,502 bytes, 3,399 raw equal and 3,390
fixed equal. Swapping the relocation owner pointer was rejected.

Only the locally built Rust replay executable runs. It links the very same
rlib with linker relaxation disabled and checks both linked bodies against
the original object outside RELA fields before execution. It reuses 138
MultiSig cases from [the #115 emulation packet](../RE-010-i3912-delay-weight-multisig-emulation-115/README.md)
on each layout. Synthetic labels preserve equality and membership. Separate
unused labels force an actual split tree when the emulated case used two
levels. An opaque test double checks call order, row stride, context and
address arguments and returns fixture labels or the full synthetic error.
Two extra tests unwind on row two after the first insertion. The binary,
signature generation and external services are outside the replay.

`offline.log` records the rebuild, replay and corruption results. The controls
cover every fixed byte, every source and target call byte, wrong relocation
offsets, kinds, addends and symbols, CIE/FDE/LSDA damage and 13 Rust changes
per layout. The unit tests also retarget an actual ELF symbol index.

## Helper boundaries and open work

`helpers.json` records five same-build helper matches outside their own
relocation fields, with equal unwind records. They are deque search
0x4554610, map lookup 0x3ed26e0, set membership 0x51d19b0 and admission
0x4d907c0/0x4d909b0. Helper matches earn no additional windows here.
The map's panic metadata points to a different source tree, including
hashbrown 0.15.2. Literal identity is open.

The admission packet's original compiler profile reproduces both admission
and both 532-byte known-user functions. It emits two 1,785-byte prechecks
and is excluded from the candidate. With the selected profile, known-user
functions measure 541 bytes. IndexMap hashing, B-tree insertion and B-tree
drop also have unequal extents. Signer recovery remains an external ABI.
The normal and cleanup drop calls resolve to the same 0x5242510 destination.
An outstanding question is which generic instantiation boundaries yield the
139-byte drop helper in the same build. No whole-ELF, full component or
progress gate claim follows from this packet.
