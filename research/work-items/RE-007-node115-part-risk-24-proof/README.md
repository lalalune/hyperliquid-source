# RE-007 #3916 risk · part-risk-24 · inputs to the #115 available balance guard

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `8d937f7e7fdb51b859b17a612e625be1f04f3457` with this packet and
the accompanying independent MIT Rust changes in
`src/node115-risk-spot-balance-guards/{src/lib.rs,src/caller_inputs.rs,tests/caller_inputs.rs}`.
No imported source. The seed list is empty. The catalogue already includes
0x3bf4950, 0x3bf4fa0, 0x4716cc0 and 0x45584b0. Both caller starts remain
unregistered. No new whole-FDE registration or gate credit requested.

## Observations

The index extents agree with the PC-relative initial locations and ranges
read directly from .eh_frame via .eh_frame_hdr. See offline.txt for FDE
addresses, bytes and Capstone Intel disassembly. Direct calls to 0x3bf4950
within these two callers are at 0x3bf4272 and 0x3bf4837. Both test result
byte 1 and branch away from the error path on inequality.

* 0x3bf2be0..0x3bf442e. At 0x3bf421d a null return from 0x4717150
  takes 0x3bf4229, selecting CL=0x30 and R15. Otherwise CL=0x31 and
  the first qword at the returned pointer supplies the suffix, even for
  zero. The paths join at BSWAP. The two zero stores overlap by one byte.
  RDX points at rsp+0x250, containing tag, eleven zeroes and eight big-endian
  bytes. RCX and R8 pass RBP and [rsp+0x10] independently.
* 0x3bf4430..0x3bf48df. The word loaded at 0x3bf45cf is saved at rsp+0x78
  before BSWAP. The second key at rsp+0x9c uses 0x32 and that swapped word.
  0x3bf481f reloads the unswapped word into RCX. R15 starts at zero
  (0x3bf4778). The 40-byte stride path forms RDX at record+24. It joins
  the 0x37c2ef0 path at 0x3bf47d8. Null RAX exits to the guard with R8=R15.
  Otherwise [RDX+8] contributes to the sum. JB goes to 0x3bf47fd with
  EDI=0 prepared there for the indirect call through 0x64e4ea8
  (RSI=0x646e978). On return the same addition and CMOVB select all ones
  on carry. Both paths update R15 and continue. Adding zero at saturation
  produces no carry. Every further positive term takes the call again.

## Inferences and limits

The guard ABI supports interpreting RDX as user, RCX as token and R8 as
unsigned token wei. The new functions accept resolved lookup and iterator
inputs. The integration test feeds the resulting key and amount into
the existing guard wrapper. Tag business meanings, selection, iterator validity,
cleanup and enclosing return objects remain open. The local opaque crate
stands in for reporting, including its unverified caller location and side
effects. The main unit's user lookup remains a placeholder, so wrapper tests
exercise the missing-user case. No new dependencies beyond std and opaque.

## Evidence

Run at repository root on Linux AMD64 with work/ available.

```sh
make doctor
make verify
d=research/work-items/RE-007-node115-part-risk-24-proof
python3 "$d/verify.py" >work/r24-replay.txt
diff -u "$d/offline.txt" work/r24-replay.txt
cargo +1.95.0 test --locked --offline --release -j2 --target-dir work/r24/build --manifest-path src/node115-risk-spot-balance-guards/Cargo.toml
python3 research/work-items/RE-007-node115-risk-spot-balance-guards/verify.py --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

offline.txt records the static comparison. The verifier checks selected
instruction sequences and branch targets, derives key bytes from decoded
store widths, offsets and operands, and models carry with integer division.
It compares a source-built Rust probe against 30 lookup and 40 aggregation
vectors. Flipping the tag immediate in a private copy of the 0x3bf461d
instruction after digest validation yields a different decoded key.
checks.txt contains Cargo test lines and the existing guard rebuild result.
Only that prior comparison uses relocation fields as documented in
RE-007-node115-risk-spot-balance-guards. The caller comparison is semantic,
with no byte identity claim, no target execution and no whole-node inference.

An initial integration in main.rs failed make verify because the existing
guard packet pins that file. It was restored unchanged. A first library
layout at crate root failed Cargo discovery. The new unit now uses Cargo's
standard src/lib.rs path and leaves the binary and old manifests intact.
