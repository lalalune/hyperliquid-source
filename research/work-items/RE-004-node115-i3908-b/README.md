# RE-004 #3908 · Spot admission error IDs across two callers

Does the orderbook's 0xc8 error carry a lookup failure, a pair number or an
outcome number when reverse metadata is inconsistent?

Base bf0aa906413e5f939677e90712503e713629347f, Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The supplied lalalune #3908 remains valid on this main snapshot. The assets
row is 3/4 with 854 windows, already beyond the issue's 471. The catalogue
still reports 465 versus 483 bytes for 0x46aa570. No reference seeds are
listed. The live issue was outside the offline scope.

## Delta and observations

[Admission wrappers](../RE-006-node115-admission-error-wrap/) left the
encoder open. [Batch 19](../RE-004-i3908-b19-wire-asset-and-scaled-product/)
matched the opposite direction and left the GOT helper external.
[Risk side lookup](../RE-007-i3916-risk-book-side-of-exact-3c087b0/)
reconstructed the helper separately. This packet connects their ABIs through
the encoder and compares both complete normal wrapper paths on synthetic
empty and singleton maps, including inconsistent rows and narrowing limits.

* ELF VA 0x289465a and 0x517a61a call 0x46aae30 with EDI=1, RSI pair,
  RDX metadata. Both store EAX at output +4, u16 0xc8 at +0 and 32 inner
  bytes at +8. Padding +2 is unspecified. At 0x46aae4e an unsigned index
  >= length (+16) branches to the bounds call with Location 0x6492f08.
* Otherwise the first word of pair row (pointer +8, stride 32) becomes RDX.
  At 0x46aae72 RSI is metadata +0x48 and RDI is stack +8. The RELATIVE
  addend of 0x64e5a60 is 0x3c087b0, also used by 0x46aac6f in the decoder.
  The singleton key/value are +8/+16 in the first map entry. The second
  map at metadata +0xd8 thus shares the selector's +0xe0/+0xe8 pointer
  and length. Its row key is +0x98. Equal sides prefer +0x18 over +0x38.
* The output byte +8 selects 0/1 with qword ID, 2 without payload or
  3 with byte 4 (missing ID row) or 2 (neither side). The unsigned branch
  at 0x46aae81 ignores both error bytes and absence alike. Pair 7 gives
  10007 in all three cases. A hit replaces the pair before range validation
  with saturating u64 arithmetic for 100000000 + 10 × ID + side.
* At 0x46aaec2 through 0x46ab014 the two conversion checks accept ordinary
  pairs below 100000 with offset 10000 and high numbers from 100000000
  through u32::MAX unchanged. The intermediate gap and wider values produce
  0xffffffff, indistinguishable in this field from the accepted maximum.
  Pair 100000 therefore fails on missing row but succeeds with ID 42 side 0.

## Offline proof

From repository root with work/index/node-115-fde.tsv present, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32 and rustc 1.95.0 (59807616e):

```sh
make doctor
make verify
bash research/work-items/RE-004-node115-i3908-b/replay.sh
```

Doctor passed. Verify stopped at the preexisting tools/elf_index.py packet
digest mismatch. The standalone replay compiles model.rs with rustc +1.95.0
--edition=2021 -O -C overflow-checks=yes and compares offline.log exactly.
check.py statically propagates concrete values through Capstone operands
and branches from each FDE entry. Only flags consumed on these paths are
modeled. No target bytes run. Rust independently uses optional tuples,
ordered search and widened arithmetic. Log columns give tag/payload and
outer tag/hex ID for each wrapper and Rust. All 24 fixtures agree twice.
Forcing error 4 into side 1 and swapping side fields both change the
stored ID and are rejected against unchanged Rust expectations.

Names and map meanings are inferred. Sparse high-index fixtures test
arithmetic without asserting reachable live metadata. Multi-entry probes,
unwind cleanup, bounds handler internals, perp arm, full decoder round trip,
wire amount to balance and source or binary identity remain open. No
normalization, new registerable windows, registry changes or gate credit.
