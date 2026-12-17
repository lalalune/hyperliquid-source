# RE-009 · State data-path builder, two more CGU copies (`0x2c7d5f0`, `0x5942870`)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` (issue #3923). Follow-up to
[RE-009-node115-abci-state-data-path](../RE-009-node115-abci-state-data-path/README.md), which rebuilt `0x38dbd80`.

| Function | #115 half-open FDE | Bytes | Equal before relocation | Equal outside RELA fields | Fields |
| --- | --- | ---: | ---: | ---: | ---: |
| Data path, copy 2 | `0x2c7d5f0..0x2c7d751` | 353 | 293 / 353 | 293 / 293 | 15 |
| Data path, copy 3 | `0x5942870..0x59429d1` | 353 | 302 / 353 | 293 / 293 | 15 |

Both bodies are relocation-qualified, not raw-equal. They are newly registered as two first-party abci windows
(706 bytes); neither extent overlapped any registered window before this packet. No gate in `research/progress.json` changes.

## Method

No new compile. [copies.py](copies.py) loads `bodies.bin` and `compiled.json` of the first packet, checks both against
that packet MANIFEST.sha256, and compares the compiled `data_path` body against every 353-byte `.text` FDE of #115.

## Observations (static, from offline.log and compiled.json)

* Exactly three FDEs qualify: `0x2c7d5f0`, `0x38dbd80` (already registered) and `0x5942870`.
* For each copy all 15 relocation fields are bound: the four GOT slots resolve to the same destinations as the first copy
  (LazyLock static `0x64f06c0`, `Once::call` `0x5c87d50`, `format_inner` `0x141e3a0`, `_rjem_sdallocx`);
  `json`, `{}.{}` and `{}/hyperliquid_data/{}` are the same addresses; `rmp` is a CGU-local copy of the same 3 bytes;
  the `Once` closure vtable (header `0,8,8`), the `&T: Display` and `String: Display` callees are CGU-local copies, each
  the same length as the first copy callee and each already registered (see `links[].window`);
  the panic `Location` has the same file pointer, line 219 and column 20; the landing pad calls `_Unwind_Resume`.
* Direct callers: `0x2c7d5f0` from `0x22ed1f0`, `0x2adce40`, `0x2b41b70`, `0x2cc1120`; `0x5942870` from `0x5485a60`,
  `0x5485f80`, `0x5942b40` (abci replay visor-state write) and `0x5a39630` (node-runtime visor save).

## Inferences

* The three bodies are one non-generic Rust function emitted once per codegen unit that uses it (local copies),
  so the source model of the first packet applies unchanged: `format!("{}/hyperliquid_data/{}.{}", base, tag, rmp|json)`.

## Not established

* The real name, crate path and static type are those of the first packet and remain inferences.
* Which tags the new callers pass is not decoded here.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-state-data-path-copies/copies.py
    python3 -m pytest -q tests/test_abci_state_data_path_copies_115.py
