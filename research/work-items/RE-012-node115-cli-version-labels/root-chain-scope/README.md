# RE-012 | Keep --chain in the root parser on node #115

Component node-runtime. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `dddf1758cb918c3bdbd05fb854217fa69ada01d7`. Addresses are linked ELF virtual
addresses before load bias. All analysis is offline.

## Which application owns the network selection?

The two Rust parsers used to disagree on
`--chain Mainnet run-validator --chain Testnet`. The executable parser
overwrote Mainnet with Testnet. The runtime parser kept Mainnet and ignored
the later selection. This matters before construction of any chain-specific
configuration. The earlier [root builder](../../RE-012-cli-config-115/CONTRACT.md)
and [command version](../../RE-012-node115-cli-version-labels/README.md)
establish the two application levels. This follows their option lookup boundary.

## Observed

* The chain reference at 0x564d9a0 and 0x425 store at 0x564d9d3 precede
  registration through 0x64e1cf0. The required bit is set at the required-name test
  (mask 1 at 0x16389b1). The global-registration test at 0x1638854 uses
  mask 8, which is clear. The [factory](../../RE-012-node115-cli-command-factory/README.md)
  and [common options](../../RE-012-node115-cli-common-settings/README.md)
  register no child option named chain.
* 0x1633b05 walks the parent child vector at +0x160 in 0x250-byte
  increments. It checks name length at +0x30 and compares the name at +0x28.
  On a match, RSI at 0x1633e4b receives the selected child, RDX a separate
  match record and RCX the shared iterator. The call at 0x1633e56 enters
  0x1630c90 again. The callee saves RSI in R12 and spills it at +0x28.
* The long lookup reads this application's +0x148/+0x150 option vector,
  with 0x1e8-byte records, then +0x130/+0x138 flags of stride 0xf0.
  Exhausting both reaches 0x1631ed0. On the ordinary unknown-option path
  through the two settings checks, 0x1631f8d resolves to 0x1635940.
  It constructs a double-dash name and calls 0x1673b90, which references
  the unexpected-argument template at 0x447d27. Neither lookup retries
  the parent's option vector.

## Reconstruction and controls

Keep root handling before command selection in the executable. In the runtime,
reject the child key even when the root already supplied a network. Both
spellings of the valid root option still work in both run modes. The negative
matrix covers no root, repeated and conflicting choices, in both spellings.
An omitted root may be diagnosed before the misplaced child in the runtime.
This does not settle duplicate options on the root, special help handling,
error precedence or arbitrary parser settings. Next, trace repeated root entries
through the occurrence validator.

## Replay

From the repository root with the pinned LFS object and GNU binutils on PATH.
The [target transcript](target.log) retains the selected instructions and bytes,
the containing unwind ranges and relocation destinations. Tool versions affect
disassembly formatting. No machine-code similarity metric or masking is used.

```sh
mkdir -p work
python3 -B research/work-items/RE-012-node115-cli-version-labels/root-chain-scope/replay.py > work/chain-target.log
diff -u research/work-items/RE-012-node115-cli-version-labels/root-chain-scope/target.log work/chain-target.log
cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked --test root_chain_scope
```

Python 3.14.7 / GNU objdump (GNU Binutils) 2.47.20260726 / rustc 1.95.0 (59807616e 2026-04-14). No captured program was executed.
No component gate changes or whole-parser or whole-node equivalence claims.

[Focused output](tests.log) includes the base failure and the passing run.
To repeat the failure, copy only `src/hl-node/tests/root_chain_scope.rs`
onto the base above and rerun the same Cargo command with the locked dependencies
cached. These tests run reconstructed Rust only. They do not establish binary
equivalence or exact error text.
