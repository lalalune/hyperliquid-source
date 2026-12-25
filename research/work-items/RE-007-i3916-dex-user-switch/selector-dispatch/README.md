# RE-010 #3920 DEX registry user selectors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6678cb6ab33ac00f065c5ff38d2116eebd7cc8d0`. Component `dex-registry`.

## Evidence

The parent established the switch alone. The flag writers in
RE-001-i3920-dexreg-user-flags used displacement addresses for six caller
references. The call instructions start two bytes earlier. [target.log](target.log)
distinguishes both coordinates and resolves the RELATIVE slots in all three
4040-byte FDEs starting at 0x2c4d2f0, 0x55b8420 and 0x55b93f0.
Linked VAs, checked subrange +0x4dc..+0x5fd exclusive in each.

The word at rsp+0x150 selects 5 if nonnegative. Otherwise XOR with bit 63
gives the index below. These are in-memory discriminants only.

| Index | GOT slot | Target | Observed effect |
|---|---|---|---|
| 0 | 0x64e7c98 | 0x448cd50 | enable or disable |
| 1 | 0x64e7c90 | 0x448d3b0 | byte 1 at 0x448d54a |
| 2 | 0x64e7c88 | 0x448d1f0 | byte 0 at 0x448d38a |

All nine paths load the byte at rsp+0x158 before calling 0x446b3f0 via
0x64e6ad8, then pass that byte in ECX, the returned row in RSI, the user at
rsp+0x130 in RDX and scratch at rsp+0x10 in RDI. Scratch tag 0x1a2 writes
14 at r14. Otherwise seven 16-byte chunks go to r14+16..128 and tag 15
is stored. Both join at +0x94e. The flag meanings remain unknown.

## Implementation and comparison

The Rust integration test in src/node115-dex-registry-user-switch/tests/selector.rs
projects the three arms onto the same selected row and calls the existing
set_user. It models only the tags of the reply. None means outside this
projection. The two flag updates follow the earlier writer evidence. Three
release tests passed including retained disabled keys at capacity, reactivation,
absent rows/maps, neighboring keys and distinct flag positions. [tests.log](tests.log)
contains the raw test summary. The static replay rejected 15/15 corruptions
of selector, call displacement, success comparison, error tag and slot binding.
No target execution, compilation identity comparison, masks or new window credit.
Authorization, the other arms, native error payload ownership and complete
handler equivalence remain open. Next trace the row selection before dispatch.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33
and rustc 1.95.0 (59807616e), using the crate lockfile and vendored sources.

~~~sh
p=research/work-items/RE-007-i3916-dex-user-switch/selector-dispatch
python3 -B "$p/replay.py" >work/selector.log
cmp work/selector.log "$p/target.log"
CARGO_TARGET_DIR="$PWD/work/i3920/sw" CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps" cargo +1.95.0 test --release --offline --locked --manifest-path src/node115-dex-registry-user-switch/Cargo.toml --test selector -- --test-threads=1
sha256sum -c "$p/MANIFEST.sha256"
~~~
