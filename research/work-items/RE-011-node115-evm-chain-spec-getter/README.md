# RE-011 · HyperEVM chain-spec getter and its LazyLock init shims (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

Five complete #115 .eh_frame FDEs, **310 bytes**, compiled from harness/ and equal to the target outside their
relocation fields; every relocation field resolves to the expected #115 static, vtable, Location, jump table or
callee (verify.py). Registered as component **evm**.

| Window | Bytes | Source (harness/src/main.rs) |
| --- | --- | --- |
| 0x46f3eb0..0x46f3fbe | 270 | chain_spec(n: Net) -> &'static Arc<ChainSpec>: match over four LazyLock statics |
| 0x4354530..0x435453a | 10 | LazyLock::new(|| build(7)) init shim (FnOnce::call_once) |
| 0x4354550..0x435455a | 10 | the same for build(8) |
| 0x4354560..0x435456a | 10 | the same for build(9) |
| 0x4354540..0x435454a | 10 | the same for build(10) |

0x46f3eb0 was on the l1-shared-p01 part list by address proximity; the owner table had it as sysroot:std
(library-location rule, from the inlined once.rs Location). The four shims had no owner evidence.

## Observations

- 0x46f3eb0 switches on a u8 through the 4-entry table at .rodata 0x7d92c4. Case n returns the address of the
  16-byte static at 0x64fda40 + 16n after checking its Once state word at +8 for zero (complete); otherwise it
  calls Once::call (GOT 0x64df9f0) with ignore_poisoning = true, the closure vtable 0x64936c0 (call_once slot
  0x46e7e80, registered std) and Location library/std/src/sync/once.rs:219:20 (0x64936a8).
- The statics hold RELATIVE-relocated init pointers 0x4354530, 0x4354550, 0x4354560, 0x4354540 and the initial
  Once state 3. Each init is mov edi, N; jmp 0x4345010 with N = 7, 8, 9, 10.
- 0x4345010 (unregistered, not part of this packet) passes 0x3dd + N (996..999) to 0x141eda0, a chain-id lookup
  over ranges of known ids, then builds a reth chain spec (it calls the registered ChainHardforks::insert
  0x5bd51a0 and a reth builder drop). Chain id 999 is HyperEVM mainnet and 998 testnet.
- 0x46f3eb0 has no direct caller; it is called through GOT slot 0x64e2200 from 0x2a1e45b, 0x2a212e3, 0x2cffb72
  (evm-rpc net_version closure, registered), 0x2d013bf, 0x433dd07, 0x4fb826b and 0x4fb909b.

## Inferences and unknowns

- Inferred: a HyperEVM network enum with four variants maps to LazyLock<Arc<ChainSpec>> statics for chain ids
  996..999. The value type is only known to be one pointer (Arc is assumed; the getter does not touch it).
- The harness build() is a stand-in for 0x4345010; it is a relocation target and not claimed. Names (Net,
  ChainSpec, chain_spec, build) are ours.

## Reproduce

    python3 research/work-items/RE-011-node115-evm-chain-spec-getter/verify.py
    cd research/work-items/RE-011-node115-evm-chain-spec-getter && sha256sum -c MANIFEST.sha256

Toolchain: rustc 1.95.0, release, opt-level 3, overflow checks, thin LTO, default codegen units, no dependencies.
offline.log holds the commands and outputs.
