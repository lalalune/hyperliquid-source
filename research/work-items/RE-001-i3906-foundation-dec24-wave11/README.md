# RE-001 / #3906: foundation lower half, wave 11

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), from
`base/src/crit_msg.rs`. The rebuilt function has the size of the whole FDE and equals it in all bytes outside its
operands: 1,541 bytes, 1,305 raw-equal.

| Node function | Bytes | Raw-equal | What it is |
| --- | ---: | ---: | --- |
| `0x150ad00` | 1,541 | 1,305 | sets up the critical-message state for a chain and a role |

RE-001-node115-crit-msg-state-configure decoded the layout, the per-chain table and the order of the writes without a
reconstruction. This packet supplies the Rust source and agrees with that account.

The change made under the lock, `0x15444d0`, is already registered by RE-001-i3906-dec24-crit-msg-payload and is not
counted here. This harness was written without that packet and compiles the same function, which supports both.

## What the matches show

- The two channel values are chosen by two `match` expressions on the chain, not by one that yields a pair: the first
  clone is shared by Testnet and Mainnet, and the second is a clone of the first value only for Sandbox.
- The chain is copied before the start-time lock is forced; the closure borrows the original.
- The closure takes the two channels by value and the role, chain and addresses by reference. A refused change drops it
  and reports `crit msg initialization not applied`, with the site record passed by value.
- The lock identity and its tracking scope belong to another module than the mutex. With all of them in one module,
  the drop of the closure (`0x154f890`) is inlined and `0x15444d0` comes out 29 bytes longer.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/*/vendor`.
- 3 operands of `0x150ad00` are not proven: the address lookup `0x1562670`, the mutex wrapper `0x14c2b50` and the
  occurrence counter `0x1563d10`. The harness has stand-ins for these.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

The source file is padded with blank lines so that the message site (line 471) and the assertion (648:13) carry the
node's positions; the extra block around the assertion only supplies the column. Field names other than the two in the
assertion text are inferred, and reading the chain as `u8` for the `match` is one spelling that gives the node's
register use, not a claim about the original text. No component gate changes. `offline.log` is the output of
`python3 -B verify.py --rebuild --self-test`.
