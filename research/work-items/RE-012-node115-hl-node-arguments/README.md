# RE-012: What do the argument reader and wallet loader of `hl_node.rs` do?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

[probe/node/src/hl_node.rs](probe/node/src/hl_node.rs) reproduces two functions
in full outside their relocation fields. Each body occurs once in the target.

| Function | Address | Bytes |
| --- | --- | ---: |
| Command, chain and key from the command line, `hl_node.rs:21` | `0x564cce0` | 598 |
| Wallet from the key argument, `hl_node.rs:493` | `0x564a410` | 614 |

Both are relocation-qualified, not raw-equal. Only `0x564cce0` is credited to this
packet. `RE-012-node115-wallet-key-loader` (commit `9ef84cfa3`) matched and
registered `0x564a410` first, with its helper and closure. The wallet source here
was written without knowledge of that packet and is a second reproduction.

```rust
pub fn args(matches: &ArgMatches) -> Args {
    let chain = matches.value_of("chain").unwrap().parse().unwrap();
    let key = matches.value_of("key").map(|key| key.to_string());
    let command = Command::new(&matches.subcommand()).unwrap();
    Args { command, chain, key }
}

pub fn wallet(key: Option<String>) -> Wallet {
    Wallet::new(key.expect("no wallet key provided").parse().expect("could not parse wallet key"))
        .expect("invalid wallet key")
}
```

- The chain is `Local`, `Sandbox`, `Testnet` or `Mainnet`, numbered from 0. The
  names are case-sensitive. A missing or other name panics, and so does a `None`
  from the command reader `0x5654bf0`, which is not examined here.
- The key is optional when arguments are read. Only the wallet loader requires it.
- The wallet starts with chain ID 1. It holds the signing key, then the chain ID
  at 0x78 and the address at 0x80.
- The secret scalar is overwritten with zeros if deriving the address unwinds. The
  text of the key is freed without being cleared.

The three panic locations of the wallet loader have columns 21, 62 and 10. The
source above gives the same columns.

## Layout and build shape

- The command precedes the key, so its tag has the larger niche. That needs a
  64-bit tag. A stand-in with a `u32` payload puts the key first.
- The chain is stored before the key, so it is declared before it.
- The block that reports a too long key follows its test only if the same unit
  also allocates vectors of another element size. With one size LLVM specializes
  the allocation helper and moves the block to the end.

## Checks

[rebuild.py](rebuild.py) uses the checks of the
[latency record packet](../RE-012-node115-abci-latency-record/README.md). All 38
operands are resolved: six strings, six source locations, three error vtables
and 23 calls. Each of 1,060 code bytes changed alone is rejected. Tests
redirect every operand, and change a chain name and the chain ID.

## Limits

- The probe's `ArgMatches` has the layout of clap 2.34.0, and its `value_of`
  (`0x4e4ca30`) is not compared here. `SigningKey`, `H256` and the 16 commands are
  stand-ins too.
- Names are ours. The lines of the argument reader's locations (21:5, 22:12 and
  26:14) are not reproduced, so its statements are laid out differently.
- Unwind tables are not compared. No gate is requested.

## Reproduce

The build needs rustc 1.95.0 and the crates in `probe/Cargo.lock`. anyhow comes
from `src/node115-base/vendor`.

```sh
p=research/work-items/RE-012-node115-hl-node-arguments
bash "$p/build.sh" work/hl-node-arguments
python3 -B "$p/rebuild.py" --objects work/hl-node-arguments --check
python3 -B -m unittest -v tests.test_node_runtime_hl_node_arguments_115
```

Next question: what are the arguments of the 16 commands that `0x5654bf0` reads?
