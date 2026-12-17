# RE-011 · #3917 · Withdrawal caller relocation closure

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Input is the [batch 1](../RE-011-node115-bridge-identity-batch-1/)
Rust object section, SHA-256
`d6c661bcca5d7f096e947db13d366c9325a9192079a9163b8a5bd974203739f0`.
Can disjoint evidence determine all 17 PC-relative operands?

## Evidence

[verify.py](verify.py) authenticates the ELF and blanks the entire
0x44d83f0..0x44d8583 FDE in its working copy before deriving any binding.
It uses only offset, width, type and addend from the compiler relocation
rows. All coordinates below are original ELF virtual addresses.

* The [mutation helper](../RE-005-node115-bridge-request-mutation/) is
  the only 562-byte FDE with both mov-to-AX tags 0x9e and 0x1a2.
  Its entry and singleton calls verify 0x3ccc690 and 0x37079a0.
  Its own expect failure at +0x213 supplies the GOT slot.
* The 433-byte FDE at 0x4527670 references the same 43-byte diagnostic,
  error vtable, unwrap slot and cleanup sequence at 0x45277df..0x4527821.
  The vtable's dynamic drop relocation agrees with its direct cleanup
  call and its size and alignment agree with the Rust probe. The unwind
  and panic slots are cross-checked against the mutation helper.
* The preceding 0x44d7f10 FDE identifies the build mode cell, state,
  closure vtable, location and Once slot at 0x44d8341..0x44d8382.
  The initializer resolves to 0x1568de0 via .rela.dyn.
* Unique path and balance diagnostic strings and the two path relocations
  with line/column pairs 145/95 and 147/68 supply the remaining data.
  Prior evidence supplies the interpretation of these sites. This
  checks placement under that attribution, without inferring the
  original link order or compiling the referenced helpers.

## Reproduce

From repository root, Python 3.12.3 and rustc 1.95.0. Static only.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-2
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-011-node115-bridge-identity-batch-1/verify.py
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make catalogue
make verify test catalogue-check
```

[Offline comparison log](records.json) includes every binding and
addend. S + A − P uses the GOT slot for GOTPCREL and the callable
address for PLT32. Reversing all writes recovers batch 1's complete
compiler output. Shifting each addend by eight in isolation fails
17/17 comparisons. Before placement 342/403 raw bytes agree.
After placement 403/403 agree with zero masks. One raw-equal window,
zero normalized-only and zero unmatched over this one-function
comparison. No additional interval or gate credit. The insertion
helper itself and the 0x4526e40 caller still need full comparisons.
