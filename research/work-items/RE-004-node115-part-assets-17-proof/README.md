# RE-004 #3908 · Full linked signed U256 scaler in node #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and tested source revision `f9da05f51bbdb6ffc24375b003743eac78660f8a`.
Non-UI static proof. Only this packet changes. The verifier, compact offline
log and manifest supply a placement candidate for the existing assets row
`node115-fp-assets-exchange-signed-scaler-434f910`. Replace its comparison
if accepted. No additional coverage, registry change or gate requested.

## Observations

[Raw log](offline.log) includes both compiler and GNU ld hex, ELF RELA
records, disassembly, CFI and test results. Addresses are ELF VAs.
The [RE-010 probe](../RE-010-node115-exchange-wide/wide.rs) rebuilds to
the registered 453 bytes before linking. Six differences from the target
remain at decimal offsets 227–229, 369 and 371–372. They lie in PLT32
at 227 and GOTPCREL at 369, each four bytes with addend -4.

* The .eh_frame CIE uses zR and pcrel sdata4. FDE 0xe9dae8 yields
  [0x434f910,0x434fad5), also reached via RELATIVE slot 0x64e7ec0.
  The registered seed search yielded no entry by this start.
* Peer FDE 0xe9e4f8 covers [0x4353990,0x4353ec4). Decoding from entry
  finds one call with a zero-extended four-word factor 90, output at
  rsp+0x30 and a byte test at output+32. Its E8 at 0x4353baa selects
  0x43be790. FDE 0xea561c and the registered multiply copy there agree
  on 1,127 bytes of extent. All 1,115 bytes outside the three registered
  fields match. Eight bytes differ within them. The peer distinguishes
  this copy from the spot product at 0x2ccddc0.
* FDE 0xcaa004 at code VA 0x144dde0 matches the independently
  [linked ruint division](../RE-002-node115-ruint-div-link/README.md)
  over all 5,874 bytes. Inverting R_X86_64_RELATIVE in .got yields just
  0x64dfb80 for that function.

## Inference and test

The scaler should share the nearby peer's overflowing multiply and use
that unique division slot. Both destinations were known in prior work.
This replay derives them without reading either scaler displacement.
GNU ld first locates the division pointer within its own GOT at a trial
base. A second link places that GOT so the pointer lands at the inferred
slot. The linker resolves both Rust relocations with relaxation disabled.
There is no instruction editing. The verifier compares the resulting
section with #115 unmasked, **453/453**, SHA-256
`9dc153ed94aeaae1a62b9681d1be89ecad53825511c986d1aa75dfeb2c4abde6`.
All 115 instructions decode and all 19 branch destinations are internal
instruction starts. The CIE matches bytewise. The FDE length and bytes
from offset 12 match. Offsets 4–11 resolve to the same CIE contents and
initial PC in their respective images. No raw FDE identity claimed.

Flipping the low bit of the actual peer factor in a private input copy
rejects the site signature. Separate links moving the product by 16 or
the GOT by 8 fail at [227] and [369,370] respectively.

## Replay from repository root

```sh
d=research/work-items/RE-004-node115-part-assets-17-proof
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" > work/assets17-replay.log
diff -u "$d/offline.log" work/assets17-replay.log
```

[Verifier](verify.py) records all build arguments. Log header gives Python,
Capstone, pyelftools, rustc and ld versions. Use Linux x86-64 with Rust
1.95.0 and GNU binutils 2.42 for the recorded output. Both Cargo commands
use --locked --offline -j2 and fresh work/ output. The earlier w3cs graph
could not resolve ark-bn254 offline. The existing node115-l1-block-number-precompile
lock and vendored ruint 1.21.1 instead reproduce the registered probe.

The assigned dependency-free crate has one library unit. scale_amount
uses u128 intermediates and exposes division writeback. scale_row adds
metadata and floating-point gates. ScaledRow::credit handles flagged
accumulation and saturation. Both are outside this FDE. Cargo runs four
adversarial tests and one Python-reference test covering returns and
input mutation. The separate RE-010 compare.rs driver also agrees on all
7,266 returns using the same corpus across 256 exponent bytes, strict
bound neighbors and limb overflow. The by-value probe cannot test caller
writeback. These are offline Rust tests. No captured code was run.

The comparison link ignores unresolved external symbols outside the
scaler and is never run. Its product and division sections measure
360 and 5,809 bytes versus 1,127 and 5,874. Helper evidence above comes
from separate registered builds. A common build reproducing both helpers
remains open. This proves placement for the probe alone, without claiming
the assigned crate compiles identically, a recovered dependency graph,
whole-module identity or runtime equivalence.

make doctor passed. make verify exited 2 at verify_packets.py on the
unrelated src/node115-agent-erase-state/nonce.rs packet digest mismatch
before and during this work. No shared files changed.
