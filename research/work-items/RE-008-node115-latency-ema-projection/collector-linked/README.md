# RE-001 #3906 foundation — does the producer match with linked helpers?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 79fd7abc14ed4d3bdca6e76991486ababac0c1ea.

## Evidence

Change types: non-ui

Proof of change: collector-key-input produced the 141-byte function
with unresolved externs, opaque 32-byte rows and 80 bytes of scratch.
Here linked_producer.rs builds an executable with safe Rust definitions,
a real DailyLiner at owner base, Trackers at +0x148, owned Rows and a
12-byte Stamp return. Both helper destinations are now verified against
actual linked symbols and exercised. This is an ABI compatibility result.
The unused owner gap models distance only and the trailing sample is
fixture input. Stack reuse precludes inferring a unique source return type.

The sibling replays verify ELF FDEs, the caller through GOT 0x64e8718,
and the consumer's UTC call at 0x4e3dfca. At 0x4e3dfd0 and 0x4e3dfd4 it
loads both halves of Rows. The qword and dword at the return pointer
are copied at 0x4e3dfe9 and 0x4e3dff4. The caller does not read them.
See offline.log for target, object and independently linked caller bytes.

## Reproduce

Runtime logs: From repository root on Linux x86-64 run

```sh
p=research/work-items/RE-008-node115-latency-ema-projection/collector-linked
rustfmt --edition 2024 --check "$p/linked_producer.rs"
python3 -B "$p/check.py" | diff - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Test results: Two independent rustc builds against the locked offline
release library produced identical caller bytes and symbol addresses.
Each wrote 6,765 bytes matching collect_latency for 0/1/64/65 hits
with an extra miss. A late negative denominator raised the expected
assertion without rotating or advancing time. Only synthetic local
test programs ran. Linked addresses depend on local layout.

## Coordinator candidate

Use records.json and compiler.hex (compiler bytes only, offset zero)
for one first-party producer at ELF VA [0x5a71d90,0x5a71e1d). Reconcile
with collector-key-input once. Raw 133/141, placed 141/141 by applying
only R_X86_64_PLT32 at +0x71 and +0x81, destination minus next PC.
Both wrong destinations and 141 one-bit mutations failed. No masks.
The build helper is 3,593 versus 354 bytes and the consumer 103 versus
630. Neither is a match. Inlining, injected time, panic paths and
the complete owner remain open. No gate requested. Next isolate the
sort/build helper from collection and compare its 64-hit split.
