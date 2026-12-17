# RE-012 Node #115 `node-runtime` Behavior Emulation & Differential Closure

This packet runs pinned Linux x86-64 node #115 machine code inside the shared
offline interpreter `tools/x86_115.py` (never executing the captured binary)
and differentially checks `src/node-runtime` + `src/node115-cli-validators`
against **190** live emulated vectors across **17** `#115` `node-runtime` entry
points (plus live execution of `#115` IPv4 parser `0x167ccb0` and `#115`
`Address::from_str` `0x150d640` / hex decoder `0x5c4dab0` + `0x5c4d920`):

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64 ELF)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `node-runtime` (Issue #3927)

## Emulated Node #115 Entry Points (`vectors.tsv`, 190 vectors / 17 entry points)

1. **`clap` `u64` validator (`0x56544b0`, 528 B, 22 vectors):** Empty string,
   `+`/`-` signs, 16-digit fast path vs 17-digit slow path, `u64::MAX`,
   `u64::MAX + 1` overflow, leading zeros, invalid digits (incl. mul-overflow +
   non-digit precedence), and exact `#115` `.rodata` error diagnostics verified
   against `node115_cli_validators::validate_u64_decimal`.
2. **`clap` `bool` validator (`0x56547d0`, 323 B, 12 vectors):** Exact `"true"` /
   `"false"` acceptance vs case/whitespace/numeric rejection with exact `#115`
   diagnostic verified against `node115_cli_validators::validate_lowercase_bool`.
3. **`clap` `NodeIp` validator (`0x56546c0`, 268 B, 18 vectors) + live `#115`
   IPv4 parser (`0x167ccb0`):** Valid IPv4 addresses, octet overflow (`256`),
   leading zero (`01.2.3.4`), length `> 15`, port suffix, trailing space, IPv6,
   and `"NodeIpParseError"` verified against `node115_cli_validators::validate_node_ip`.
4. **`clap` `Chain` validator (`0x564df90`, 345 B, 14 vectors):** Exact
   `"Mainnet"`, `"Testnet"`, `"Sandbox"`, `"Local"` acceptance vs case/unknown
   rejection (`"Matching variant not found"`) verified against `node_runtime::cli::validate_chains`.
5. **`clap` `String` validator (`0x564e0f0`, 171 B, 4 vectors)** &
   **`str_to_owned` (`0x5655d60`, 115 B, 4 vectors):** Owned string cloning and
   exact `(cap, len)` preservation.
6. **`clap` `User` validator (`0x5654920`, 365 B, 10 vectors)** &
   **`clap` `Address` validator (`0x5654a90`, 346 B, 10 vectors) + live `#115`
   `Address::from_str` (`0x150d640`) & hex decoder (`0x5c4dab0`/`0x5c4d920`):**
   Identical accept/reject partition across 10 hex/address inputs, `CoreError(tag=0xb3)`
   vs `InvalidAddress` error formatting.
7. **`NodeStreamRole` RMP `visit_str` (`0x3bd37f0`, 109 B, 10 vectors) &
   `visit_bytes` (`0x3bd36e0`, 266 B, 10 vectors):** `"Evm"` (`0`),
   `"Broadcaster"` (`1`), and invalid string/byte (including invalid UTF-8)
   rejection with `expected=2`.
8. **`<NodeError as Display>::fmt` (`0x564ad60`, 1,177 B, 22 vectors):** All 22
   niche-tagged `NodeError` variants (`tag=0x00` arm 3 + `tag=0x2e..=0x43`),
   differentially checked against `node_runtime::error::NodeError::fmt`.
9. **`<NodeError as Debug>::fmt` CGU 1 (`0x564a710`, 1,610 B, 22 vectors) &
   CGU 2 (`0x5a8a880`, 1,610 B, 22 vectors):** All 22 variants verified
   identical across both CGUs and matched against `node_runtime::error::NodeError`.
10. **`<GossipConfigInner as Debug>::fmt` (`0x5656a20`, 462 B, 1 vector)** &
    **`<&GossipStatus as Debug>::fmt` copy 1 (`0x2c7c740`, 156 B) & copy 2
    (`0x5a2e380`, 156 B):** Exact struct names and field names in order
    differentially verified against `node_runtime::gossip_config::GossipConfigInner`
    and `net_utils::GossipStatus`.
11. **`NodePort` 7-port switch (`0x5a5e5c0` + `.rodata` jump table `0x9394e8` &
    `u16` tables `0x607018`, `0x60f8f2`, 7 vectors):** Live emulation of all 7
    discriminants `0..=6` -> `[4001, 4002, 4003, 4004, 4005, 3998, 3999]`
    differentially verified against `node_runtime::node_port::NodePort`.

## Offline Rust Test Closure & Negative Controls

- `src/node-runtime/tests/behavior_emulation_115.rs` parses `vectors.tsv`
  offline and asserts all 190 vectors across all 17 `#115` entry points.
- `tests/test_node_runtime_behavior_emulation_115.py` verifies `MANIFEST.sha256`,
  runs `emulate.py`, checks 3 negative corruption controls (patched `#115` `.text`
  instruction in `0x56547d0`, patched `.rodata` byte in `0x607018`, and tampered
  `vectors.tsv`), and runs clean empty-`CARGO_HOME` `cargo +1.95.0 test --offline --locked`.

## Reproduction

```bash
python3 research/work-items/RE-012-node115-node-runtime-behavior-emulation/emulate.py
python3 -m unittest tests.test_node_runtime_behavior_emulation_115 -v
```
