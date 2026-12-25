# RE-012: How does node #115 load its gossip config at startup?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: `0x5644fd0..0x5645ffb`, one complete FDE, 4,139 bytes, `node/src/gossip_config.rs:60`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured binary is never executed
  and the probe is never run.

## Answer

The source is [probe/node/src/gossip_config.rs](probe/node/src/gossip_config.rs), `ReloadableGossipConfig::load`:

1. Explicit root IPs give a fixed config: these roots, `try_new_peers` set, the chain, no reserved
   peers, no peer count, `split_client_blocks` clear. The override file is not looked at.
2. Without roots, `override_gossip_config.json` is loaded if it is a file. If that fails, the node logs
   `failed to load gossip config file at ...` and returns error `0x41` with the file name and the cause.
3. Without roots and file, the chain decides (jump table `0x9287b4`, entry by entry equal):
   `Sandbox` has root 54.95.235.126, `Testnet` has 13.231.133.202 and 54.249.160.165. `Local` and
   `Mainnet` return error `0x40` with the file name.
4. The config must be for the requested chain (line 86) and have a root (line 87). Both panic.
5. The node logs `using gossip config (override_gossip_config.json): ...` and returns the config in an
   `Arc`. The log names the file in all three cases.

Each read of a tracked config also reports the error of its last load, as `0x565c340` does.

## What is compared

[rebuild.py](rebuild.py) requires, with the checks of
[gossip-config-fallback-match](../RE-012-node115-gossip-config-fallback-match/README.md):

- the complete FDE: 3,631 of 3,631 bytes outside relocation fields, 3,719 of 4,139 raw. No other FDE is equal;
- the target of all 127 fields: strings and templates by content, panic locations by path, functions by address or
  registered label, and one target address per compiler symbol and the reverse;
- the jump table of the chain.

The unwind record is equal too (`tools/unwind_compare_115.py`, see Reproduce): range, frame program, CIE,
personality and exception table.

## What decided the match

- The path is built by a function that returns a `String`; every use allocates it again.
- `root_node_ips` is tested first and moved in a later `match`, which leaves its drop flag.
- `Local` and `Mainnet` have an arm each. With a common arm there is no jump table.
- The function ends in `return Ok(..)`. With a tail expression the test of the drop flag is
  inverted (4,141 bytes). Together with column 13 of both assertions this suggests a nested block.
- The read guard is an enum of a lock guard and a plain reference, the two words that `0x5646000` returns.

## Limits

- `is_file`, the tracker's loader, the rate-limited report, `LimitedDisplay` and the error type are stand-ins. They are
  bound by address, and their own packets describe them. Names of our types and functions are guesses, except
  those in the target's strings.
- Chain names follow `ChainKind` in `src/node115-base`. This function shows only the values 0 to 3.
- Four locations have the target's path but another line; that of the assertions also has another column.
- `src/node-runtime` already implements the same decisions; this packet does not change it. No gate changes.

## Reproduce

Every dependency is vendored in this repository, so an empty Cargo home works.

```sh
P=research/work-items/RE-012-node115-gossip-config-loader
$P/build.sh OUT && python3 $P/rebuild.py --objects OUT --check
python3 tools/run_tests.py --only tests/test_node_runtime_gossip_config_loader_115.py
```

For the unwind record, pass the object of `OUT/target/release/deps` that defines the `load` symbol and that symbol to
`python3 tools/unwind_compare_115.py OBJECT SYMBOL 0x5644fd0`. Two clean builds gave the same `compiled.json`.
Each compared code byte is changed in turn and rejected. The test also moves every operand and every jump table entry.
