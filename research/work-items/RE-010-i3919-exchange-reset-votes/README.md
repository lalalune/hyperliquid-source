# RE-010 · #3919 · Exchange reset-index vote calls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bb4d125c5853e6d89755b01514f678c48edc712e`. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [previous comparison](../RE-010-node115-whole-exchange-proof/README.md)
left these two functions unregistered. This Cargo probe builds its MIT
[reset.rs](../RE-010-node115-whole-exchange-proof/reset.rs) directly, retaining
the original zero displacements in [rebuilt.hex](rebuilt.hex). Each complete
142-byte FDE agrees on 130 bytes. All 12 raw differences per function are
GOTPCREL operands. Neither function is raw-equal.

| Wrapper range (end excluded) | Vote FDE | Side inverted | Side zero | Context offset |
| --- | --- | --- | --- | --- |
| 0x5490540..0x54905ce | 0x538cd30 | 0x5395f97 | 0x5396836 | 0xb9b |
| 0x54905d0..0x549065e | 0x5397b50 | 0x53a0db7 | 0x53a1656 | 0x7c0 |

The verifier reads actual .eh_frame ranges, decodes both vote bodies and checks
the side bit, caller context adjustment and convergent status branches. The
fourth register argument differs between builds of the handler. Both wrappers
overwrite ECX with the saved side at +0x20 before using its incoming value.
On tag 2 they return byte +8. Otherwise they copy the remaining 191 bytes,
commit, and return 0x11. The SetBole interpretation follows
[the vote fixtures](../RE-010-node115-set-bole-reset-index/README.md) and
`src/exchange/src/set_bole.rs`. The tail layout and helper ABIs remain
projections. No claim for the callers, helpers or whole-component identity.

[bindings.json](bindings.json) records both target bodies, source digest,
raw difference offsets and every four-byte mask. Each object RELA must have
addend -4 and the named symbol. At +0x24 and +0x74 the linked calls use
0x64e6480 and 0x64e6488, whose RELATIVE entries name exact FDEs 0x369b770
and 0x369b650. At +0x4c, 0x64df508 has GLOB_DAT for undefined memcpy.
Each slot is checked separately on both targets. No linked bytes enter the source.

Test results: On Linux x86-64, two isolated Rust 1.95.0 release builds
(panic abort, one codegen unit) agreed. Controls rejected 284 single-byte
changes, six symbol substitutions, six valid-slot redirects and four status
changes. The exchange crate passed 235 tests including set_bole_reset_index.
The overlap sweep was clean before and after registration.

Runtime logs: [offline.log](offline.log) records the static comparison.
No captured code ran. Replay from the repository root with Python 3.12,
Capstone and pyelftools as logged.

```sh
p=research/work-items/RE-010-i3919-exchange-reset-votes
python3 "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml
python3 tools/byte_window_overlaps.py
```

The remaining identity question includes which additional vote callees belong
to exchange. These two source-cited FDEs do not close the denominator.
