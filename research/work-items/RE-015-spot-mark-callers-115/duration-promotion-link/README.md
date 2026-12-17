# RE-015 #3909 Shared duration promotion call graph

Component constants. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 526aa229f87c07e45cb9b7b04e941d5f47b672c4.

## Evidence

Change types: non-ui

Proof of change: previous comparisons isolated map collection,
small sort and bulk insertion in different builds. The same rows
rlib now supplies all six definitions below. The promotion probe's
tail reference selects the BTreeMap specialization. Its object
references bind directly to the matching insertion sort and bulk
builder and through GOT 0x64e9240 to the matching large sort entry.
The builder names both the exact dedup iterator and the local
rebalance section. These checks require symbol identity as well
as byte agreement. The target caller at ELF VA 0x3cc855f takes
the large sort path given successful length preservation above 63.
Short sort is a separate branch of the shared collector.

## Reproduce

Run from root with work/ present, Linux x86-64, Python 3.12.3,
Capstone 5.0.7 detail, binutils 2.42 and rustc 1.95.0. Static only.
The temporary cdylib and target are never loaded or executed.

~~~sh
q=research/work-items/RE-015-spot-mark-callers-115/duration-promotion-link
python3 -B "$q/verify.py" | cmp - "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Runtime logs: offline.log contains source hashes and commands,
negative control, FDEs, raw bytes, disassembly, fields, observed
bindings, panic records, placed bytes and JSON metrics. MIT sibling
probes bulk.rs, map.rs, collector.rs and driver.rs use sysroot
alloc and core (MIT OR Apache-2.0), no Cargo dependencies.
Compare complete post-ThinLTO object symbols with complete FDEs.
Apply S-4-P with observed addresses, no masks. Verify RELATIVE
slots, dynamic imports, unwind PLT, six messages and seven locations.

| ELF start | bytes | raw differences | fields | placed differences |
|---|---:|---:|---:|---:|
|387e760|418|34|9|0|
|4370010|554|0|0|0|
|36f0d60|262|31|8|0|
|353a200|1459|71|18|0|
|3654490|383|0|0|0|
|3524c90|891|68|17|0|

Test results: two clean builds agree. Reject 3,967 byte flips,
52 shifted fields and six truncations. Removing the extra split_off
user changes the builder from 1,459 to 2,100 bytes. This is compiler
context only. No split_off behavior inferred for duration prices.

## Results and limitations

Attach to pending 0x387e760 and node115-rsc-353a200 placement
proposals without duplicate credit or gate changes. Six of eight
selected definitions match. Row collection is 466 versus 718 bytes
and drift::sort is 1,489 versus 2,076. Neither receives alignment
or credit. Allocator implementation, original types, exception
metadata and final layout remain open. Next isolate the drift
merge and recursive call boundaries in this shared build.
