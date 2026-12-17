# RE-015 #3909 duration promotion drift sort

Component constants, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 643279c827fecfab7e975b19260a978c7759fb93. MIT probe, Rust
1.95.0 sysroot core/alloc MIT OR Apache-2.0. Static only.

## Evidence

Change types: non-ui

Proof of change: duration-promotion-sort produced 1457 bytes against
2076. The foundation peer placement for node115-rsc-3deffc0 retained
four fields at offsets 310, 1341, 1431 and 2054. Building the same
duration-promotion-sort/promote.rs ring-to-map operation as a two-unit
rlib and retaining it from a separate cdylib now reproduces the entire
0x3deffc0..0x3df07dc .eh_frame FDE with stock ThinLTO.

At 0x36f0dfd the large-sort entry calls this body. Its four quicksort
calls at 0x3df00f4, 0x3df04fb, 0x3df0555 and 0x3df07c4 use the same
RELATIVE slot 0x64e9818 pointing to 0x42be030, separately compared in
duration-promotion-sort. Both copy calls resolve to the memcpy GLIBC_2.14
GLOB_DAT slot 0x64df508. No claim about the loaded implementation.

## Reproduce

Python 3.12.3, Capstone 5.0.7 detail, binutils 2.42, rustc 1.95.0.
From root with work/ present. No emitted artifacts executed.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115/duration-drift-link
rustfmt --edition 2021 --check "$p/driver.rs"
python3 -B "$p/placement.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Runtime logs: offline.log records commands, source hashes, raw symbol,
target instructions, relocation identities, placed bytes and JSON totals.

Test results: two clean builds agree. All 24 differing bytes are in six
GOTPCREL fields. S-4-P at observed addresses yields 2076/2076, no masks.
Reject six shifted slots, 2076 single-byte changes and truncation.
14 codec tests passed. Baseline catalogue-check reported stale
research/catalogue/byte-coverage.json.

## Results and limitations

Controller candidate for replacing the residual fields of the existing
rust-core window only. No new coverage or gate. This proves consistency
with observed placement. Original build partition, other symbols in this
link and full ELF equivalence remain open. Next test the same crate
boundary on the 418-byte map collector's indirect large-sort call.
