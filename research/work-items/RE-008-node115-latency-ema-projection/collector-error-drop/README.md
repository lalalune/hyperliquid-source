# RE-001 #3906 Foundation utilities — collector error ownership

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9409e05d0012c3fcdb67feb25b641f46ee19367e. The previous
[adapter](../collector-fmt/README.md) used a boxed byte and produced
26 bytes of cleanup. Can ordinary Rust drop glue explain both slot zero
references and the conditional transfer?

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) records the complete ELF VA
FDE 0x50efea0..0x50efeae. Both 0x649ff88 and 0x649ffd0 have RELATIVE
entries to this function. It reads +16, returns for zero and otherwise
tail transfers the word to 0x50f0580. No direct E8/E9 references found
to the entry in .text. The compiler vtable selects the matching adapter
destructor. Its only PLT32 at +9 references io::Error drop glue. Binding
to the separately registered node115-w20-unattributed-b-50f0580
(S - P - 4) gives **12/14 raw, 14/14 placed**, no masks. Propose this
one rust-core window to the controller. No extra helper credit.

The probe uses Option<std::io::Error> and two tuple owners to encourage
sharing the destructor. Its String writer only forces trait erasure.
The original Rust types remain inferred. The local helper differs in
extent (172 vs 206). The replay authenticates the previously linked
206-byte body separately. No integrated allocator or full gate claim.

## Reproduce

Test results: Run from the repository root with the versions in the log.
The probe uses only std. No captured code executes.

~~~sh
d=research/work-items/RE-008-node115-latency-ema-projection/collector-error-drop
python3 -B "$d/check.py" | diff - "$d/offline.log"
rustfmt --edition 2021 --check "$d/probe.rs"
~~~

Runtime logs: [offline.log](offline.log) records two agreeing rustc -O
object builds, absent, OS and custom error ownership checks, fourteen
byte mutations and two wrong destinations rejected. Next trace the
two sibling table callers to distinguish their formatter inputs.
