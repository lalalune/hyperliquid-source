# RE-015 #3909 duration promotion and recursive price sort

Component constants, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d48137c278340a3ddd3ee63130a247cc1d16d168. MIT probes and replay
adapted from duration-promotion-link. Rust sysroot core/alloc MIT OR
Apache-2.0. Static only. The temporary cdylib assumes compatible malloc
and sdallocx and must never be loaded.

## Evidence

Change types: non-ui

Proof of change: the duration-promotion-link 16-unit build emitted a
1489-byte drift::sort with a separate merge reference at +0x40c.
Holding bulk.rs and driver.rs fixed and setting the ThinLTO instruction
import limit to 200 gives a 2076-byte definition with two memcpy references
and four calls via 0x64e9818. ELF RELATIVE binds those and the recursive
call at 0x42be531 to 0x42be030. The same quicksort definition calls back
to 0x3deffc0 at 0x42be7bc. The matched promotion at 0x387e760 reaches
this cycle via 0x64e9240 and 0x36f0dfd. This checks the static choices
available after the flat miss above 63 at 0x3cc855f. It does not imply
quicksort runs on an already ordered ring.

Runtime logs: offline.log contains ELF VA ranges from .eh_frame, complete
target instructions, object bytes, symbols, source hashes, commands,
placement and JSON counts. The replay checks full internal symbol
identities including self references and the local sort4 section,
panic data and paths, RELATIVE entries, memcpy import and unwind PLT.

## Reproduce

From repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0. No Cargo resolution for the probe.

~~~sh
d=research/work-items/RE-015-spot-mark-callers-115/duration-recursive-sort
python3 -B "$d/verify.py" | cmp - "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Test results: two clean builds agree. Two raw equal and six placement-only
matches over eight FDEs, 8313 bytes, 42 PC-relative fields (S-4-P with
observed destinations), zero masks or residuals. Reject each single-byte
flip, changed field and truncated body. All 14 codec tests passed.
Baseline make verify catalogue-check passed.

## Results and limitations

Controller should attach this common-build evidence to existing sort
windows without additional byte credit. No gate requested. The original
flags are unknown. Row collection stays 466/718 and bulk_push changes
from 1459 to 1985 bytes outside these eight functions. Allocator bodies,
dynamic runtime binding and whole ELF remain open. Next test a partition
that preserves collection and bulk construction with their caller.
