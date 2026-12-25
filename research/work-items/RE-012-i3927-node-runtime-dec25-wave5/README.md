# RE-012 #3927, dec25 wave 5: profiled read of the validator wallet (1 FDE, 3,628 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x2a45950` equals the compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`.
- Tag: node-runtime, first-party (location `node/src/startup.rs:111:34`).

It continues two packets: the lock comes from [profiled locks 02](../RE-012-node115-profiled-locks-02/), the wallet from the
[wallet key loader](../RE-012-node115-wallet-key-loader/). The [location edge](../RE-001-node115-loc-edge-2a45af3/) described one branch.

## Observed

1. The function takes a read lock on a profiled reader-writer lock and measures the time to get it and the time it is held.
2. If the last load of the watched file failed, it reports `Last load of FileModTimeTracker failed: ` and uses the old value.
3. It copies the 32 key bytes at +0x18 of the value and builds a wallet from them. An invalid key panics with `invalid validator wallet`.
4. If the lock has tracking, it also computes how long the read overlapped a waiting writer and records that with the call site.
5. If the lock is sampled, it calls the sampler with 50. If both times add up to more than 3 seconds, it forces a lazy value in some modes.
6. If it unwinds while it owns the key, it overwrites the secret with zeros. One path then also writes the scalar one.
7. Both callers are in the lock scope `0x29c61c0` (`0x29c6239` untracked, `0x29c6a42` tracked).

## What the bytes required

| Source form | Effect when it is changed |
| --- | --- |
| The secret is zeroed and then set to a constant one | without the second write one landing pad is shorter |
| The key parser can panic | otherwise the two arms change places |
| The address function lets the pointer to the key escape | otherwise the tracked arm does not load the first key word again (506 of 597) |
| The held time is `acquired.elapsed()`, the wait is `end.duration_since(start)` with both by value | stack slots move |
| The mode check is `#[inline]` | stack slots move |
| The lock and the tracker are compiled in the crate of the function | otherwise three references go through the GOT |

## Inferred, not established

- The key type follows the public `ecdsa`, `elliptic-curve` and `zeroize` crates in layout and drop. That the node uses them is
  inferred. The harness contains no code from them.
- The key parser, address function, sampler, recorder, report writer and both lazy values are stand-ins. Their bodies are not credited.
- The node has two copies of one std location (`once.rs:219:20`, `0x6411248` and `0x63fe278`), the harness has one. `verify.py` checks
  that both copies hold the same path, line and column. In the node the two lazy values may be forced from different crates.
- The other fields of the configuration, the meaning of the modes and all names except the source paths and message texts.
- Each source form above is one that gives the bytes, not the only possible one.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on an FDE start
or in the PLT, that referents and destinations correspond one to one (except the two copies above), every named destination, the source
locations and paths, the constants and the message texts. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural
corruptions. `offline.log` has the output. `harness/Cargo.lock` has no registry entry.
