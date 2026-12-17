# RE-001 · #3917 · BridgeRequest tag 6 unlock tuple encoder 0x44ea040

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base `fdafa33a4`.

[Batch 6](../RE-011-node115-bridge-identity-batch-6/) matched the tag 4 validator-set encoder
0x44e8f00 but left the tag 6 encoder 0x44ea040 (1,972 B FDE) with 190 differing bytes at
offsets 0x4c6..0x596: the compiled body cleared the upper U256 limbs of the trailing nonce
token after the other token stores, the target before them.

## Observations

- 0x44ea040..0x44ea7f4 is one complete .eh_frame FDE (work/index/node-115-fde.tsv).
- The BridgeRequest dispatcher 0x4526230 calls it directly with E8 at 0x4526ac5 (checked by verify.py).
- [harness/](harness/) builds ethers-core 2.0.14 with Rust 1.95.0, opt-level 3, overflow checks,
  ThinLTO and two codegen units, pinning the existing six RE-001 tuple encoders plus three
  inline(never) wrappers. Symbols use v0 mangling, so verify.py selects the body by its demangled
  type, `<(String, U256, Vec<H160>, Vec<H160>, Vec<U256>, u64) as AbiEncode>::encode`, without
  reading the target.
- That body is 1,972 B, has 32 RELA fields (128 B) and **0 differing bytes outside those fields**.
- After placing the 32 fields against ELF destinations the body equals the target over all
  1,972 bytes (**raw-equal**). Every single +8 addend shift (32/32) and merging the two Token drop
  destinations are rejected.
- Negative control: [harness_min/](harness_min/) pins the same type alone. Its body has the 190
  differing bytes at 0x4c6..0x596. Its unlinked SHA-256 `55e1adb4...` equals the batch 6 probe
  object, so the two independent builds agree on the mismatched form.

## Inferences

- The tag 6 element types are (String, U256, Vec<Address>, Vec<Address>, Vec<U256>, u64), as batch 6
  inferred from the loads. The remaining gap was codegen-unit context, not source shape: the same
  monomorphization compiles to the target store order when it lands in a CGU together with the
  other bridge tuple encoders and wrappers.
- Field roles: GOT slots for _rjem_malloc, _rjem_sdallocx, ethabi encode (0x169e350),
  handle_error, handle_alloc_error and panic_in_cleanup come from unique .rela.dyn RELATIVE entries.
  The Vec<Token> drop goes to 0x44e3500, _Unwind_Resume to 0x63f0a50.

## Unknowns and limits

- This build gives one symbol for both Token drops. In the target, the call fields at +0x5de and
  +0x66d go to 0x3d8fae0 (binding `recursive`), and the fields at +0x6e8, +0x713, +0x744 and +0x751
  go to 0x44e1830 (binding `outer`); objdump of 0x44ea040 shows the calls at 0x44ea61d, 0x44ea6ac
  (0x3d8fae0) and 0x44ea727, 0x44ea752, 0x44ea783, 0x44ea790 (0x44e1830). This split is copied from
  the batch 6 probe records, which derived it from the target. It is not derived from this build.
  So 24 of the bytes in unlock.placed.bin (six 4-byte call fields) rest on that target analysis, not
  on the harness output. verify.py checks that every field offset and symbol agrees with the
  assignment, and that the merged (single-drop) assignment fails. The window credit for these
  24 bytes is under the coordinator placed-operand policy review.
- The harness does not reproduce the real CGU partition of the node. It shows that a partition exists
  in which this exact body is produced. The upstream crate layout, the linker order and the exception
  table bytes are not established.
- No gate change. The bridge identity gate stays false.

## Replay

```sh
p=research/work-items/RE-001-i3917-bridge-tag6-unlock-encoder
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B -m unittest tests.test_bridge_i3917_tag6_unlock_encoder_115 -v
```

verify.py builds both harnesses (crates.io: ethers-core 2.0.14, ethabi 18.0.0, tikv-jemallocator
0.6.0, locked) and needs GNU c++filt 2.42 or later for v0 demangling. It never runs the node.
[offline.log](offline.log) holds the commands and outputs, including the negative control.
