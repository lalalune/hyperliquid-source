# RE-011 #3921: node #115 0x29f0bd0 is drop_in_place of a revm-context 41.0.0 Evm (HyperEVM instance shape), equal outside relocations

- Component: evm (revm EVM value dropped by the HyperEVM block executor; callers 0x296403c and 0x2967518).
  Dependency: vendored-crates (drop glue of published revm-context 41.0.0 / revm-handler 41.0.0 types).
  Allocated to info-api-p01 by address proximity only; no first-party info-api credit.
- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses,
  ends exclusive. The node is never executed.
- Scope: the complete .eh_frame FDE 0x29f0bd0..0x29f0cd4 (260 bytes). Excluded: its callers and callees (Context drop
  0x29e8ec0, Vec<EthFrame>::drop 0x2325a00, the precompile-provider drop 0x29ef520, FrameStack drop 0x29f55b0) and data.

## Result (observation, offline.log)

verify.py --rebuild --self-test builds harness/ with rustc 1.95.0 and prints

    PASS: 1 FDEs, 260 B compared, 214 raw-equal, 48 relocation bytes, 0 other differences
    8 negative controls rejected

Relocation fields are masked in the comparison; their node destinations are decoded and must give one address per
symbol (records.json); none were filled from the target. Bindings printed by verify.py:

| node address | symbol in the rebuild |
|---|---|
| 0x29e8ec0 | drop_in_place of Context (BlockEnv, TxEnv, CfgEnv, &mut EmptyDBTyped of up::DbErr40, Journal, (), LazyLocal) |
| 0x2325a00 | Vec of revm_handler EthFrame, Drop::drop |
| 0x29ef520 | drop_in_place of HlP (stand-in precompile provider) |
| 0x29f55b0 | drop_in_place of FrameStack of EthFrame |
| 0x64df4a0 | jemalloc sdallocx (GOT) |
| 0x64df4c0 | core::panicking::panic_in_cleanup (GOT) |

control_cgu16.py (same harness, codegen-units=16) prints a 253-byte body that is not relocation-qualified (offline.log).

## Type (observation from the layout, inference about the names)

revm_context::Evm with CTX = Context (as in RE-011-i3921-revm-host-sstore-2977910), INSP = (), I = EthInstructions of
EthInterpreter (Box of 0xa00 bytes = 256 fn pointers + 256 u16 gas costs, at +0x470), P = a 0x80-byte provider whose first
field is a std HashSet of 20-byte addresses (+0x3f0), F = EthFrame (512 bytes; FrameStack at +0x480, its Vec at +0x490).
Drop order Context, instruction table, provider, frame stack is declaration order of revm_context::Evm.

What is a stand-in (inference, not proven): the concrete database error type (up::DbErr40, 56-byte error payload that gives
the node Context size 0x3f0) and the provider HlP (std HashSet of Address, [u128; 5], bool). Only their sizes, alignment,
niche and drop shape matter for this body: the bool gives HlP a larger niche than SpecId, which makes rustc place the
provider before EthInstructions, as in the node (main() prints size_of Evm and the offsets; probe value 0x4b0 0x470 0x3f0 0x480 0x200 0x3f0, not in offline.log).

## What the build needs (observations from probe builds)

1. No share-generics (plain cargo, no harness/sg.sh) and -C codegen-units=2, with de::drop_evm and de::drop_ctx in their own
   module (harness/src/main.rs). Then Vec of EthFrame Drop::drop stays a call and the provider drop in the cleanup pad is a
   separate promoted function (ctrl, bucket_mask in rdi/rsi), as in the node. codegen-units=1 inlined the Vec drop in a probe build (share-generics on; not in offline.log);
   codegen-units=16 gives the 253-byte body of control_cgu16.py (offline.log): its pad calls RawTable::drop with a pointer.
2. harness/src/main.rs also holds the 0x2973440 calculate_caller_fee probe (ca, cb) and the sstore callers; they are part of
   the measured build because CGU partitioning depends on the whole crate. Keep the file unchanged.

Run: python3 -B research/work-items/RE-011-i3921-revm-evm-drop-29f0bd0/verify.py --rebuild --self-test (needs the cargo
registry offline; about 3 minutes).
