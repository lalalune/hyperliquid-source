# RE-008: drop of a node-runtime spawn-and-await future (1 window, 96 B)

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The ELF is read, never executed; the harness is built, never run.

## Result

0x2aadf50..0x2aadfb0 (96 B) is the drop glue of an async fn future. All 88 non-relocation bytes equal a
rustc 1.95.0 build (thin LTO, codegen-units 2, tokio 1.53.1 and jemalloc from the repository vendor trees) of
`harness/src/main.rs`. The two relocation fields are GOT calls: `_rjem_sdallocx` and the Arc `drop_slow`,
which decodes in #115 to the registered 100-byte `Arc::drop_slow` at 0x5a8c980.

Its only caller is 0x2ae3b7a inside 0x2ae27c0 (5,375 B), which the function-owner table
(RE-001-node115-function-owners) assigns to node-runtime by its own location node/src/evm_kvs.rs:17.
Registered under component node-runtime.

## What the match shows about the future (inference from the layout the build reproduces)

- unresumed state: an Arc at +0x0 whose pointee type is defined in another crate (with a local type the call
  is direct; see controls), a nullable boxed slice at +0x8 (pointer, length; freed when both are nonzero)
  that is dropped before the Arc, and 32 bytes of data without drop glue at +0x18;
- state 3 (the only await): a tokio `JoinHandle` at +0x38 (inlined `drop_join_handle_fast` CAS 0xcc to 0x84,
  else the vtable slot at +0x20), state tag at +0x40.

Unknown: the real names and types. The harness uses `Option<Box<str>>`, `Arc<Mutex<Vec<u8>>>` and
`[u64; 4]` as layout-equivalent stand-ins; the Arc pointee in #115 is whatever 0x5a8c980 drops.

## Observations (offline.log)

- `verify.py --build` rebuilds the harness and reproduces `bodies.bin`.
- `verify.py --controls`: 16 B of Copy data instead of 32 B loses the window; an Arc of a local type loses it.

## Method

`bodies.bin` holds the harness body with relocation fields zeroed; no #115 bytes are copied into it.
Relocation destinations were decoded from #115 and checked against the harness symbols.

## Reproduce

    python3 -B research/work-items/RE-008-node115-evm-kvs-spawn-future-drop/verify.py
    python3 -B research/work-items/RE-008-node115-evm-kvs-spawn-future-drop/verify.py --build
    python3 -B research/work-items/RE-008-node115-evm-kvs-spawn-future-drop/verify.py --controls
