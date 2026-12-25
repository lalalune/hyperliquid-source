# RE-011 · #3922 · System transaction builder 0x232dff0

- Component ID: `evm-rpc`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source: independently written MIT Rust over cached alloy 2.1.1 crates (MIT OR Apache-2.0).
- Claim status: partial identity evidence. One function becomes a relocation-qualified window. No gate
  changes, and `identity` stays false.
- Included: the builder. Excluded: its callees, the lock scope and token lookup, which the harness models.

## Result

`0x232dff0..0x232e7c5` is the function that turns the stored system transactions of a block into RPC
transactions. [RE-011-node115-i3922-step2-b](../RE-011-node115-i3922-step2-b/README.md) left it without a
compiled match and asked how it lowers its envelope switch and cleanup.

| Compared | Result |
| --- | --- |
| Body | 2,005 B in both; 1,896 raw equal; every difference is inside 28 four-byte relocation fields |
| Relocation targets | 22 symbols, one destination each, checked against named callees, `.got` slots or data |
| Switch tables `0x5ea758`, `0x5ea76c` | 10 arms land on the same offsets |
| Exception table `0x210b0c` | 112 B equal |
| Call frame program | equal |
| Panic Location `0x642dc60` | different by construction: the node has `evm_rpc/src/evm_store.rs:627:32` |

The only direct caller checked here is `0x2a0bdc8` in `0x2a0b970`.

## Observations

- Arguments: result vector in `rdi`, block pointer in `rsi`, row vector in `rdx`, pointer to a shared pointer in
  `rcx`. The block is consumed. Its header hash is computed on first use through `0x43ccd70`.
- Each 0x120-byte row is moved out whole. The transaction goes to `0x176d6c0` with an all-zero signature.
- Sender: an explicit row sender wins. Without one, a creation gives zero, a call with empty input gives
  `0x22` repeated 20 times, and a call with input asks `0x29ba3d0` with the label `system_txs_by_block`.
- The receipt of each row is dropped after its transaction has been pushed.
- Index, block number and block hash are always set. Base fee and block timestamp are always absent.
- The lock scope call has a landing pad (`0x232e75b`) that frees the envelope, so it can unwind.

## Inferences

These source choices gave the match. The first two are also kept as rejected controls. They do not prove
the original text.

- The loop destructures `(index, SystemTx { tx, from, .. })` in its pattern. Binding the row first does not match.
- The envelope is moved into a `Recovered` value and converted by a function that was optimised
  separately and inlined by ThinLTO. This answers the switch question: the signer is stored before the
  switch at `0x232e4a4`, and each arm writes its payload and tag straight into the converted value.
- The empty-input test belongs to the helper that receives the contract address by value.
- The harness needs `bytes` 1.10.1. With 1.12.2 the inlined buffer drop passes the data pointer by
  value; the node passes the address of the field (`0x232e68c`).

## Unknowns and limits

Type, field and helper names are not in the binary. Callee bodies are not compared here. As a size check only,
eight harness callees have the node's size (`0x16ef450`, `0x22da790`, `0x2310540`, `0x2828870`, `0x23001a0`,
`0x23130f0`, `0x230bc40`, `0x43ccd70`) and three do not: `0x23046c0` (270 B here, 125 B in the node), `0x2312560`
(195 and 94) and `0x23012b0` (413 and 273). The lock scope and token lookup are modelled only as far as their
signatures. Linked placement is not compared.
The dependency versions other than `bytes` are the ones cached here, not versions read from the node.

## Controls

[variants.py](variants.py) builds seven wrong sources: zero address for empty input, index from one, base fee
present, explicit sender ignored for calls, a lock scope that cannot unwind, the row kept whole, and the
envelope converted in the same crate. All are rejected. It also corrupts the opcode, a relocation, a
symbol, a constant, the label, a switch arm, the exception table and the call frame program.
Four harness tests cover sender precedence, block fields, all five transaction types and an empty
vector. Only the harness runs. The node is never executed.

## Reproduce

Python 3 with pyelftools, rustc 1.95.0 (59807616e), offline registry. Versions and checksums are in
[Cargo.lock](harness/Cargo.lock).

```sh
p=research/work-items/RE-011-i3922-system-tx-builder-match
cargo +1.95.0 test -p rows --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Results are kept in [records.json](records.json) and [offline.log](offline.log).
