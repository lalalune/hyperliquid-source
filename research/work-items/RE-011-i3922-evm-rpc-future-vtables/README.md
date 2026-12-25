# RE-011 #3922 · evm-rpc: 17 boxed async handler future vtables as data windows

Refs #3922 (evm-rpc) and #1363 (data sections). Linux x86-64 node #15, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never executed. Partial: this adds
data windows only. It changes no function count and the evm-rpc identity gate stays false. New code is MIT.

## Question

The evm-rpc method wrappers (`0x2d0xxxx`, the eth_sendRawTransaction request poll `0x16b3dd0` and its callback
`0x16b60b0`) move a handler future to the heap and keep it as `Pin<Box<dyn Future + Send>>`. Each such type has a
32-byte vtable `(drop_in_place, size, align, poll)` in `.data.rel.ro`. Which of the `.data.rel.ro` objects read by the
192 counted inventory functions are such vtables, and does rustc emit the same 32 bytes for them?

## Method ([vtables.py](vtables.py))

- Shape: an object read by a counted function (RIP operands of RE-001 `decode.load()`, as in
  [RE-011-i3922-evm-rpc-call-targets](../RE-011-i3922-evm-rpc-call-targets/README.md)) with `R_X86_64_RELATIVE` words
  at +0 and +24 whose addends are function starts, no relocation at +8 and +16, a nonzero size, a power-of-two align,
  no function pointer at +32, and no covering data window.
- Consumer check, from the reader code and not from the vtable: within the 16 instructions before the
  `lea vtable(%rip)`, `mov edi, size` is followed at once by the allocator call and a `mov edx, size` copy length;
  the same function has the alloc-error site `mov edi, align; mov esi, size`. A control with size + 8 accepts none.
- Owner: kept only when every registered slot window (drop at +0, poll at +24) is component evm-rpc.
- Probe ([probe-src/probe.rs](probe-src/probe.rs)): one `repr(C, align(A))` byte array of the size per distinct
  (size, align), with a Drop impl and a Future impl, coerced to `Pin<Box<dyn Future<Output = u8> + Send>>`; rustc
  1.95.0, opt-level 3, one codegen unit. Each vtable is its own 32-byte `.data.rel.ro` input section with
  `R_X86_64_64` at +0 (drop_in_place) and +24 (poll).

## Result ([offline.log](offline.log))

17 vtables pass shape, consumer and owner checks, and all 17 are raw-equal to the probe vtable of the same
(size, align): 544 B, 34 relocation words, first-party `evm-rpc`, registered in
`research/data-windows/evm-rpc-future-vtables.json`. 14 distinct (size, align) pairs; sizes run from 0x88 to 0x8b0,
align 8 except eth_estimateGas and eth_call (16).

- 15 are the handler futures of the evm_rpc.rs method wrappers (eth_feeHistory, eth_estimateGas, eth_call,
  eth_getLogs, eth_getBlockByHash/Number, eth_getBlockReceipts, eth_getTransactionByHash, eth_getTransactionReceipt,
  the two system-tx lists, the two block transaction counts, the two by-block-and-index lookups); 2 are the
  eth_sendRawTransaction forwarder futures (`0x6409150`, `0x640e940`).
- Every drop slot is a registered evm-rpc window. 13 poll slots are registered evm-rpc windows; the poll slots
  `0x2a1fd20` (eth_feeHistory), `0x2a2a0e0` (eth_call), `0x2a2cb70` (eth_getLogs) and `0x17480e0` (forwarder) are counted
  inventory functions that are not compared yet.
- Excluded by owner: `0x64534b0` (axum JSON body extractor future read by the router `0x2e3cb60`; drop window info-api,
  poll window foundation/vendored-crates). Rejected by the consumer check: `0x64411d8` and `0x644ae98` (no reader
  allocates their size next to the load; they are not shown to be boxed futures).
- Effect on the call-target packet: data-window gaps of the counted inventory 62 -> 45 (last line of offline.log;
  that packet is not rewritten here).

## What this does not show

- The size and align words were read from #15; the probe reproduces them by construction. Raw equality confirms the
  4-word layout rustc gives a `dyn Future` vtable and the absence of further slots, not the future types themselves.
  The independent evidence is the consumer check (the compared reader code allocates and copies exactly that size).
- The drop and poll words are zero-filled `R_X86_64_RELATIVE` slots whose addends are #15 `.rela.dyn` values; the
  probe does not compile those functions. That the slot is a `Future` poll (not another single-method trait) is an
  inference from the slot targets being the async handler polls and from the wrapper source.

## Reproduce

```sh
P=research/work-items/RE-011-i3922-evm-rpc-future-vtables
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/vtables.py --verify
python3 tools/run_tests.py --only tests/test_evm_rpc_future_vtables_115.py
```

A rebuild needs Rust 1.95.0, pyelftools and capstone: `--scan`, `--build DIR` (new directory), `--objects DIR`,
`--register`; offline.log holds the output of every step.
