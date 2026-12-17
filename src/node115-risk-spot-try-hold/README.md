# node115-risk-spot-try-hold

Independently written Rust (MIT) that rebuilds node #115 `0x3c0de20`: compute
the spot token and wei for an order, then raise the spot hold, returning a
niche-encoded status. `ext` provides ABI stand-ins for the two GOT callees
(`0x3c479c0`, `0x3bf4b00`). Evidence and limits:
`research/work-items/RE-007-node115-risk-spot-try-hold/README.md`.
