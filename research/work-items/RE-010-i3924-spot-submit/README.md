# RE-010 #3924 · Spot submit core, three copies (0x2c00460, 0x54ec710, 0x54eca90)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and an independent Rust rebuild only. No captured program ran.

## Result

Three complete .eh_frame FDEs of 893 bytes each (2,679 bytes) are reproduced by one
compiled rustc 1.95.0 function, `State::submit` in [harness/src/main.rs](harness/src/main.rs).
Every byte outside the 11 relocation fields per copy is equal (0 differences); 849, 859 and
859 bytes are raw-equal. Each relocation symbol reaches exactly one node address
([offline.log](offline.log), [records.json](records.json)). The three copies are byte-identical
apart from the displacement of the halted flag and the call targets:

| Copy | Start | Halted flag | Apply step called |
| --- | --- | --- | --- |
| central exchange | 0x2c00460 | +0x42ac | 0x2bfd360 |
| timed router | 0x54ec710 | +0x42ac | 0x54e9610 |
| recording router | 0x54eca90 | +0x4e1c | 0x54e6510 |

The recording copy is built with `--cfg recording`, which only moves the flag.

## Observations

- Callers: spot_send token wrapper 0x245b750 (call at 0x245b84a) and the sub-account spot processors
  0x2c032c0 / 0x54f3230, both already registered, and the recording send_asset gate 0x59d97f0.
  The extern signature in [RE-010-node115-sub-spot-processors](../RE-010-node115-sub-spot-processors/transfer.rs)
  is `submit(s, from: &User, to: &User, token: &str, amount: &String, mode: Option<u64>) -> Result<(), E>`;
  the two `Option<u64>` words arrive on the stack (+0x1c8/+0x1d0 in the target frame).
- Halted byte set: `Err` tag 0x108. Token index: GOT call 0x46dbba0(name, &state+0x90) returns
  `Option<usize>`; `None` gives tag 0x107 with the name copied into a new String (malloc via GOT 0x64df480).
- Amount: GOT 0x43099f0(&str) returns `Result<16-byte value (align 4), E>`; spot info: Vec of 0x158-byte
  records at state+0xa8, `.get(index).unwrap()` (location 0x64768d8, `l1/src/spot_meta.rs` per the owner table);
  wei: GOT 0x421e9d0(&value, true, info byte +0x49) returns `Result<u64, E>`.
- Request at rsp+0x10: mode at +0, a u64-tagged enum 3 at +0x10, token +0x20, wei +0x28, a niche-encoded
  `None` at +0x30 (0x58 bytes), from +0x88, to +0x9c, a one-byte `None` tag at +0xb0 (0xc8 bytes in all).
  The apply step returns `Result<40-byte value, E>`; its first two words (String capacity and pointer) are freed.

## Inferences (not proven)

- Halted and unknown-token errors come from one inlined helper returning `Result<usize, E>`: this gives the
  node merged error-store block (tag in BP, three payload words, of which two are undefined for 0x108).
- The request is a repr(Rust) struct declared {from, to, token, wei, via: Option<User>, mode, extra: Option<Big>, kind};
  rustc field reordering then gives the node offsets and the declaration order gives the node store order.
- `codegen-units = 4` (in harness/Cargo.toml) is needed; 1 and 16 give 856 bytes with another stack layout.
- Names (`submit`, `token_index`, `apply`, `Req`, `Kind`, `Big`) are inferred. The error enum, request, spot
  record and state are layout models, and every callee is a stand-in; no credit is claimed for callees.
  Component `exchange` follows the spot_meta.rs location; the timed and recording copies are monomorphized for the
  router states.

## Reproduce

Rust 1.95.0 with the vendored crates under `src/` (offline, locked).

```sh
python3 -B research/work-items/RE-010-i3924-spot-submit/verify.py
python3 -B research/work-items/RE-010-i3924-spot-submit/verify.py --build
python3 tools/run_tests.py --only tests/test_action_dispatch_i3924_spot_submit_115.py
(cd research/work-items/RE-010-i3924-spot-submit && sha256sum -c MANIFEST.sha256)
```

The first command replays against #115, the second rebuilds both configurations and compares.
No gate changes.
