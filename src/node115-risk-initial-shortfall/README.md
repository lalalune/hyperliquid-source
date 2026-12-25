# node115-risk-initial-shortfall

Independent clean-room Rust reconstruction of node #115 `risk` (`#3916`, `RE-007`)
`UserState::initial_shortfall` (`0x3bebd70..0x3bec0f2`, `898 B`), eliminating the
extent mismatch previously registered under `RE-007-node115-risk-available-margin`.

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- On Linux the probe uses the vendored `tikv-jemallocator` 0.6.0. Both the executable and tests link offline with the committed lockfile. The [linkage comparison](../../research/work-items/RE-007-node115-risk-probe-linkage/README.md) checks the original #115 object matches.
- Evidence packet: `research/work-items/RE-007-i3916-risk-initial-shortfall/`.
