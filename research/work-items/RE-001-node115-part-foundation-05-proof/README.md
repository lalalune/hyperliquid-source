# RE-001 #3906 — tagged-count copy dispatch

Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Change types: non-ui. The tested revision is the commit introducing this packet.
The source change is confined to src/node115-tagged-count/{copy_dispatch.rs,tests/copy.rs}.

## Proof of change

The dependency-free no_std crate previously projected only the scalar count.
Its unit test uses 2,058 [frozen vectors](../RE-001-node115-tagged-count/vectors.tsv)
and tests/adversarial.rs covers tag widths and unsigned boundaries.
The [existing compiler comparison](../RE-002-node115-hashbrown-hyper-raw/README.md)
already covers the three helper bodies. The new Rust module projects which path
consumes the count in two 319-byte callers. No added Cargo dependencies.

Observed in the authenticated ELF, using PC-relative signed 32-bit FDE starts
from the indexed CIEs and checking the extents directly in .eh_frame:

* At 0x2afcf40 and 0x2afd080 the expression starting at +12 uses RSI offsets
  0, 16, 24 and 40. TEST uses all tag bits, CMP EAX uses 32. CMOVAE drops
  a borrowing subtraction and CMOVB applies the cap. At +0x3c CMP RAX,RDX
  followed by JB takes the shortfall path only for strictly larger requests.
* The taken edge at +0xf7 preserves RDX in RBX and passes RSI in RDI.
  Calls at 0x2afd03d and 0x2afd17d recompute the count at 0x2b77ea0.
  Stack words +32 and +40 receive request and result. Slot 0x64df898
  resolves via R_X86_64_RELATIVE to 0x161dc50, which takes the second
  word's address first, then the first word's address. Its RIP-relative
  format at 0x440fba describes length followed by advance amount.
* Otherwise TEST RDX,RDX and JNS separate high-bit requests into a call
  through 0x64df498 with EDI zero and RSI=request. JNS preserves ZF for
  JE to +0x77 (EAX=1). Positive signed requests reach the call through
  0x64df480 with RDI=request.

Inference: the catalogue's bytes Buf::copy_to_bytes matches support naming
these paths bounds, length overflow, empty and allocate. The Rust projection
assumes stable fields between reads. It stops at the first dispatch and
does not model allocation success, copying, unwinding, receiver validity,
original ABI or reachability of extreme inputs in live use. No new byte
windows, normalization, compiler identity or gate credit. Other callers
at 0x152de90 and 0x1767560 remain outside this proof.

## Test results and runtime logs

From repository root on Linux x86-64 with Python 3, Capstone, pyelftools and
Rust 1.95.0, replay the [offline log](offline.log) as follows.

```sh
p=research/work-items/RE-001-node115-part-foundation-05-proof
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-tagged-count/Cargo.toml
python3 "$p/verify.py" > work/dispatch-replay.log
diff -u "$p/offline.log" work/dispatch-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Five Rust tests pass. The verifier compiles the crate and check.rs with
rustc -O, uses the frozen count column only to choose boundary requests,
and reduces decoded arithmetic and branch conditions statically. Both
callers agree with Rust and the separate helper on 11,287 rows each.
Changing JB to JBE in a private byte copy produces 2,058 differences,
including a false shortfall on an empty request. No captured code runs.

An initial lib.rs edit failed make verify because the original packet pins
that file. Restored it byte-for-byte. Both the integration test and probe
import copy_dispatch.rs by path and use the unchanged crate as a dependency.
The projection is not exported by the pinned library.
