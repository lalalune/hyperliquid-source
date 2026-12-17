# node115-risk-leverage-default

Independently written Rust (MIT) for node 115 `0x448b970`: an entry is at its default when two
u64 fields are zero and its leverage equals the perp default (`0x420adb0`, assets lane, modelled by an
opaque stand-in). `main` is a harness only. Comparison status (extent mismatch, no credit):
`research/work-items/RE-007-node115-risk-leverage-default/README.md`.
