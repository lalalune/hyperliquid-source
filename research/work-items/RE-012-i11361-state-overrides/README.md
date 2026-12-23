# RE-012-i11361-state-overrides: the state overrides of eth_call and eth_estimateGas

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `60ff6e4c09`. The cache functions are
  revm-database 41.0.0 by [an earlier build match](../RE-011-i3922-cache-db-commit-basic/README.md).
- Claim status: observation for `observations.txt` and the two vector files; inference where labelled.
- Scope included: the reader of the parameter, its effect on the account cache, the refusals and
  their replies, the same behaviour in `hl-node`.
- Scope excluded: execution after the overrides, delegated code, every progress gate. No byte
  window is registered.

## Question

`hl-node` answered -32000 to any state override that was not empty. What does #115 accept, and what
does the simulated transaction find afterwards?

## Observations

**Reader** `0x22a9ef0` (body `0x1e24360`, one account `0x1efdb60`, field names `0x2745310`). Both
methods use it. 102 JSON texts are in `reader-vectors.tsv`, 51 of them refused.

- The parameter is an object or `null`. Keys are addresses of 40 hex digits with an optional `0x`.
  A repeated address replaces the earlier row.
- The fields are `balance`, `nonce`, `code`, `state`, `stateDiff` and `movePrecompileToAddress`,
  each optional or `null`. An unknown name or a repeated field is refused, unlike in block overrides.
  An array gives the fields in this order and may stop early.
- `balance` and `nonce` take a JSON integer or text in decimal, `0x`, `0o` or `0b`; empty text is 0.
  `code` is hex text or an array of bytes. Slot keys and values must have all 64 hex digits.

**Apply** `0x2a2ffe0`. `apply-vectors.tsv` has 150 cases (six stored accounts, 25 field sets), run
with #115's own cache constructor `0x5be62f0`, lookup `0x294e890` and commit `0x2950340`.

- An account that does not exist starts with balance 0, nonce 0 and no code. A row without fields
  still creates it in the cache.
- `state` replaces the storage: the cache row gets the state "storage cleared", so other slots do not
  come from the store. `stateDiff` keeps the storage. The exception is an account that is empty after
  the other fields (balance, nonce and code): if `stateDiff` has a slot, its storage is cleared too.
- `state` and `stateDiff` together are refused, also when both are empty.
- Code that starts with `ef01` must have 23 bytes and version 0. `ef` and `ef00` are ordinary code.
- `movePrecompileToAddress` has no effect.

**Order and replies.** `0x2a098b0` (`eth_call`) and `0x2a07040` (`eth_estimateGas`) apply the
overrides after the block environment and before the transaction is prepared. A refusal ends the
request with code -32602 and one of these messages:

```text
Invalid bytecode: Eip7702 is not 23 bytes long
Invalid bytecode: Unsupported Eip7702 version.
account 0xabcdef09090909090909090909090909090909fe has both 'state' and 'stateDiff'
```

## Implementation and checks

`src/hl-node/src/http_server/state_overrides.rs` reads and applies the parameter. Its unit tests
compare every row of both vector files. `state_overrides_change_only_the_simulation` in
`src/hl-node/tests/evm_simulation_context.rs` checks both methods over loopback HTTP.

```sh
p=research/work-items/RE-012-i11361-state-overrides
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml | cat
bash $p/controls.sh
```

`verify.py` rejects six one-byte changes to the target and `controls.sh` rejects six source faults.
`offline.log` holds the results.

## Limitations

- `verify.py` adds three packed byte operations and the `fs:` prefix to the interpreter. Hooks: heap,
  copies, the processor feature probe `0x5cadd50` ("none"), the printer `0x5c55110` of the unexpected
  value in an error text, and the account store `0x43c8f80`.
- The text that #115 gives for a parameter the reader refuses was not derived; `hl-node` answers
  -32602 `Invalid params`.
- `hl-node` answers -32000 for valid delegated code (`ef0100` and an address), because `src/evm` does
  not follow a delegation. #115 accepts it.
- #115 walks the accounts in the order of a randomly seeded hash map. With errors in several accounts
  the reported one can differ from `hl-node`, which goes by address.
- Inference: a slot without a row in a cleared account reads as zero. This is the rule of the
  published crate; #115's storage lookup was not run here.
