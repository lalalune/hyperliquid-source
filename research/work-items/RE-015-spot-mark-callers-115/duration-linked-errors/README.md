# RE-015 #3909 linked duration promotion error paths

Component constants, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c02c69bc6633cfebdbb6692293f5c07b6cfbb31e. MIT probe and
verifier, rustc sysroot MIT OR Apache-2.0. Static observations.

## Evidence

Change types: non-ui

Proof of change: duration-unified stopped at object relocations for
twelve functions. This comparison reads the final linked Rust cdylib.
Start at exported promote paired with ELF VA 0x387e760 from the call
at 0x3cc855f. Follow direct calls, RIP references and RELATIVE addends
in both images. Require consistent one-to-one addresses on repeated
edges. Twelve additional complete helpers cover 705 bytes.

The collector error path enters 0x141e264. Capacity overflow reaches
0x141e280 via 0x141e26d. Allocation failure reaches 0x141e251 via
0x141e273 and continues through 0x5c827a0, 0x5c9af00 and 0x5c78370
to the callback boundary at 0x5c81140. Quicksort's slice failure
0x16817e0 loads the same formatter through 0x64e0a98 three times.
The 266-byte formatter 0x1689420 uses the 200-byte decimal pair table
at 0x46ea12. Also compare panic, unwrap, formatted panic and ordering
violation helpers, including their messages and source locations.
These paths are available in the binary. Reachability with valid rows
is unresolved.

Runtime logs: offline.log has build inputs, linked ELF hash, symbol
addresses, FDE bounds and file offsets, instructions, raw bytes, edges,
data pairs and JSON counts. Input layout remains a 16-byte key plus
32 opaque bytes. No new inference about timestamp representation.

## Reproduce

Repository root, work/ present, Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0 with default linker. Standalone
build using duration-unified/imports.json. No Cargo dependencies
for the probe. Never load the library with the probe allocator.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115/duration-linked-errors
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Test results: two clean links agree byte for byte. Of 24 complete
function pairs (12469 bytes), four are raw equal including recursive
median, twenty require placement. 406 raw differences, 109 rel32
fields recomputed from paired destinations minus next IP, zero masks
or residual differences. Reject 12469 byte flips, 109 field changes,
24 truncations, 73 inconsistent destination bindings and a first-byte
flip for each of 36 data comparisons including repeated paths.
All 14 codec tests passed.

## Results and limitations

Controller review candidates absent by start VA at base are rust-alloc
0x387e760, 0x3dcbe40, 0x3654490 and rust-core 0x4370010, 0x4364dc0.
Keep existing dependency credit for shared helpers. No gate requested.
Layout is observed, including destinations on first encounter. Neither
layout prediction nor runtime allocator identity follows. The linked
malloc and sdallocx imports stand in for target local slots. Stop at
rust_begin_unwind, the OOM closure and pad_integral. External imports,
exception metadata and full ELF equivalence remain open. Next compare
the entry resolver at 0x3f15c10 with both insertion paths.
