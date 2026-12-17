RE-011-i3922-jsonrpsee-methods-drop
===================================

Refs #3922 (evm-rpc identity gate). New code is MIT.

Result
------

One node #115 .eh_frame FDE, **126 B**, matches a rustc 1.95.0 ThinLTO rebuild up to relocations:

- raw-equal: 94 B;
- relocations: 8 (32 B);
- non-relocation differences: none.

`verify.py --rebuild` reproduces the body byte-identically from `harness/`.

| window | B | raw-equal | function | direct callers |
| --- | ---: | ---: | --- | --- |
| `0x174ec20..0x174ec9e` | 126 | 94 | `drop_in_place::<jsonrpsee_core::server::Methods>` | tail jmp `0x174d4f7` and landing-pad call `0x174d506`, both in `0x174d4d0` |

**No bytes are credited here.** The same extent was already registered, as foundation window
`node115-i3929-hse2-174ec20` (RE-002-i3929-harness-same-extent-wave2, a vendored-crate census match). That happened while
this packet was being prepared. This packet reproduces the same body independently. What it adds is the evm-rpc call
chain and the eth_sendRawTransaction attribution below. 0x174d4d0 is already registered as foundation twin
`node115-fde-twin-174d4d0`. Neither registration is touched.

Call chain (offline.log; verify.py checks the callers, 0x175136b and the method name)
------------------------------------------------------------------------------------

- 0x17512c0 is a first-party evm-rpc function. It:
  - calls 0x15a02d0 through the GOT with `esi = 0` to build a 0xc8-byte context;
  - stores its own `bool` argument after the context;
  - calls 0x16b4720 (`RpcModule::new`);
  - calls 0x16b3c40 with the 22-byte name `eth_sendRawTransaction` at 0x4806e7 (lea at 0x17512f3, `mov ecx, 0x16` at 0x17512fd);
  - drops the error String unless the result tag is 3;
  - drops the context `Arc` through the GOT (0x64e21a0, which points at 0x16bc1a0);
  - returns the two `Methods` words.

  Its landing pad calls 0x174d4d0 at 0x175136b.
- 0x174d4d0 decrements the context `Arc`, then tail-jumps to 0x174ec20.
- 0x174ec20 decrements the callbacks `Arc` (slow path through the GOT at 0x64e2290, a registered `Arc::drop_slow`), then drops the boxed extensions map:
  - `RawTable` drop 0x16d4db0;
  - `sdallocx` of 0x20 B.

  Its landing pad calls the `http::Extensions` drop 0x174e5d0. That window is already matched by
  `RE-011-i3922-forwarder-response-drops`.

Inferences
----------

- The module is jsonrpsee 0.26 `RpcModule`. The node vendors `z_vendor/jsonrpsee-core/src/server/rpc_module.rs`.
- Methods carries http 1.x `Extensions`. With jsonrpsee-core 0.26.1 and http 1.6.0, the Methods drop is
  relocation-qualified. The result tag 3 fits a three-variant `RegisterMethodError` whose `Ok` takes the next niche.
- 0.26.1 reproduces, but the exact jsonrpsee version is not proven. Alternative pins for 0.24.7 and 0.26.0 failed to
  compile in this harness, because nothing enables serde std. So no version-sensitivity control was run.
- The registered method takes a context of 0xc8 B plus a `bool`. Path crate `inner` stands in for it.
  Its contents are invented, and only its size and the GOT call shape matter.

Unmatched by this harness (negative results, from variants.py)
--------------------------------------------------------------

| FDE | target B | harness B | function |
| --- | ---: | ---: | --- |
| 0x17512c0 | 190 | 189 | the builder. The harness calls `Arc::drop_slow` directly (5 B); the target calls it through the GOT (6 B) |
| 0x16b4720 | 262 | 272 | `RpcModule::<Ctx>::new` |
| 0x16b3c40 | 221 | 220 | `RpcModule::<Ctx>::register_method`. Already registered as `node115-i3929-hse2-16b3c40` (foundation census harness) |
| 0x174d4d0 | 73 | 72 | `drop_in_place::<RpcModule<Ctx>>`. Already registered as `node115-fde-twin-174d4d0` |

The drop_slow target 0x16bc1a0 is also already registered, as `node115-i3929-hse2-16bc1a0`. The foundation census harness matches 0x16b3c40 and 0x16bc1a0. This harness does not.
The GOT form of the drop_slow call means the target instance is external to the caller code unit. Neither
a same-crate context nor this harness reproduces that. The real context type and its crate split are unknown.

Reproduce
---------

    python3 research/work-items/RE-011-i3922-jsonrpsee-methods-drop/verify.py
    python3 research/work-items/RE-011-i3922-jsonrpsee-methods-drop/verify.py --rebuild
    python3 research/work-items/RE-011-i3922-jsonrpsee-methods-drop/variants.py

- The first command is the self-test, which needs only the binary. For the window it checks:
  - the binary SHA-256;
  - the source and target SHA-256;
  - relocation-qualified equality;
  - both direct callers;
  - a flipped-byte negative and an unmasked negative, which must both be rejected.

  It also checks the 0x175136b to 0x174d4d0 call and the method-name lea and length.
- `--rebuild` and variants.py also need rustc 1.95.0 and the locked crates.
