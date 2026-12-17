# RE-002 #3929 | alloy-evm next-number boundary on node #115

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base `8d937f7e7fdb51b859b17a612e625be1f04f3457`. Static only.

## Observations

The vendor inventory and build provenance agree on one unversioned
`z_vendor/alloy-evm/` occurrence at file offset 0x435cad. The full path
starts at 0x435c90. Its unique R_X86_64_RELATIVE addend in .rela.dyn
selects .data.rel.ro slot 0x648f510 with length 62 and position 136:21.
The seed catalogue is empty. The verifier checks four indexed FDEs against
their actual PC-relative starts, ranges and CIE pointers in .eh_frame,
then decodes the complete ranges linearly and checks selected edges.
See [offline.log](offline.log) for hashes and raw instruction bytes.

[RE-021](../RE-021-scaled-precompile-route-115/README.md) already describes
the constructor route and all-ones guard. Rechecking the call at 0x2a0715e
via slot 0x64e6e10 gives 0x433dc40. Under SysV register preservation,
argument 3 of 0x2a07040 plus 0x1c78 becomes argument 4. Its +0x1d60
word (outer +0x39d8) enters RBX. The new link to the vendor site is:

* Equality with UINT64_MAX branches at 0x433de33 to 0x433e716. RDI takes
  the location above. Slot 0x64df520 resolves to 0x1681da0, which forwards
  the location in RDX with a pointer to `attempt to add with overflow`
  and ESI=0x39 via slot 0x64df6b8 to 0x1680e80. The 28-byte prefix is
  consistent with a tagged length (57 >> 1). UD2 follows the constructor's
  indirect call.
* Fallthrough calls 0x432a680. On normal return, the straight-line path
  increments RBX once, stores it at RSP+0x158 and passes it in RDX to
  0x47354f0. No other explicit RBX write intervenes.

## Source test and limits

The four archive checksums come from existing comparison locks listed in
verify.py. The wave-2 0.37.1 harness enables overflow checks. Its public
alloy-evm source (MIT OR Apache-2.0) shares the entire env.rs hash with
0.36.0 and 0.39.0. The alpha archive lacks this file at the observed path.
The shared EvmEnvInput::for_next field expression at 136:21 predicts both
the increment and the precise addition failure. The probe keeps that one
line at its original coordinate with a minimal u64 parent accessor.
Padding fixes the line by construction. Rust selects the column and
overflow behavior. Only the checked build panics at maximum. The unchecked
build wraps to zero, inconsistent with this branch for the plain expression.

This supports an inlined next-block number calculation. It cannot select
a unique release, rule out local patches or explicit checks, establish
global flags/features, or recover the private parent type. The archive
comparison covers only these four pins. No whole crate build, native
execution, full CFG, downstream helper semantics, unwind cleanup or byte
match is claimed. All three selected indirect call slots resolve. No
registerable implementation window or gate change.

## Replay

From repository root with the #115 FDE index present, run the offline
check (only the independently built probe executes):

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-alloy-evm-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

For the full logged run, stage the locked public inputs once, then run
offline. The verifier checks each archive before parsing its source.
The corruption control flips JE to JNE in a copy of the actual branch
and requires rejection independently of the ELF digest.

```sh
for v in 0.1.0-alpha.3 0.36.0 0.37.1 0.39.0; do
  curl -fsSL "https://static.crates.io/crates/alloy-evm/alloy-evm-$v.crate" -o "work/alloy-$v.crate"
done
python3 "$p/verify.py" --archives >work/alloy-replay.log
diff -u "$p/offline.log" work/alloy-replay.log
```
