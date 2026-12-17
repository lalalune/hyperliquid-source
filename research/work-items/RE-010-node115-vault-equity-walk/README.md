# RE-010 · which vaults `Vault::vault_equity` adds up in #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: vaults. Refs [#3925](https://github.com/lalalune/hyperliquid-source/issues/3925).
Base `7ce55c1bb`. Addresses are ELF virtual addresses with half-open ranges.

**Question:** does `0x44aad40..0x44ab017` skip a child that repeats or that equals the
vault itself? Pull request [#11178](https://github.com/lalalune/hyperliquid-source/pull/11178)
proposed that change to `aggregate_vault_equity`. The target does neither.

The [earlier packet](../RE-010-node115-vault-aggregation/) settled this for the deposit and
withdrawal loops. This third loop had only been hooked, never interpreted.

## Observations

[verify.py](verify.py) interprets the authenticated bytes with `tools/x86_115.py`,
over B-trees laid out in memory. It reaches 163 of 175 instructions.

- The vault's own address at `+0x8c` is looked up first (`0x44aad5e`).
- With relationship tag 2, each stored key is then looked up once, in tree order
  (`0x44aaf62`). The loop ends on the stored count, not on any key comparison.
- A stored key equal to the vault's address is still added: 600 + 600 is 1,200.
- Signed overflow saturates and the walk continues, so order can change the total.
  Each saturation is reported once.
- The 48 rows cover six tags, leaves of 0 to 11 keys, trees up to nine levels deep,
  the vault stored among its children, and saturation both ways.
- The Rust in `src/vaults` already matches every row in debug and release builds.

## Negative controls

Seven one-byte changes to the target each change rows or stop the run. Five wrong Rust
walks compile and fail, including the exact change proposed in #11178.

## Reproduction

```sh
python3 research/work-items/RE-010-node115-vault-equity-walk/verify.py
python3 -m unittest -v tests/test_node115_vault_equity_walk.py
```

Python 3.12.3 and Cargo 1.95.0; [offline.log](offline.log) has the output.

## Limits

The amount lookup `0x44a9430` and the overflow report are hooks. Two rows repeat a key;
they are malformed on purpose, since a B-tree set cannot hold them. Whether the node ever
stores a vault among its own children is not established. [verification.json](verification.json)
lists the 12 instructions not reached: padding, panic tails, and two jumps that need an
empty node or a state excluded by earlier checks. No captured binary was executed, no
library source changed, and no gate or byte count changes. Next: the code that inserts
into the child set, to learn whether the vault's own address can get there.
