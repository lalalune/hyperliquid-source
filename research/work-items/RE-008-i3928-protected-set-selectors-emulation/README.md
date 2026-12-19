# RE-008 #3928: which per-chain protected set does each #115 staking path read, and what does it hold?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`validator_lifecycle.rs`
  `ValidatorLifecycleState::manual_unjail` and the vote-target check; **model change**) and its caller
  `src/hl-node/src/signers.rs`. New test `tests/protected_set_selectors_115.rs`.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `9e07050f5e` (lane base). No reference source
  was used.
- Claim status: the selector results, static state words, unjail statuses, vote/no-vote outcomes, the
  set on `0x3c35a10`'s stack and the site census in `vectors.tsv` are **observations** from interpreting
  target bytes with `tools/x86_115.py`. The labels "selector A/B", the std `LazyLock`/`Once` roles and the
  chain names (1 Sandbox, 2 Testnet, 3 Mainnet, after RE-015) are **inferences**. That the model's
  `private_ip_exempt` is the selector-A set at `0x3c3a776` is the model's existing reading, not re-derived
  here.
- Scope included: selector A `0x46f3fc0` and B `0x46f40b0` with `Once::call` `0x5c87d50`, the closure
  `0x46dc4d0` (vtable `0x6493680` `+0x20`), the initialisers `0x46e7ff0`, `0x46e83c0`, `0x46e87c0`,
  `0x46e7ec0` and their B-tree callees; the jailing body `0x3c3c260` arms 0 and 2 with the owner-to-signer
  collector `0x451d7f0` and its callees; `0x3c35a10` up to `0x3c35b0d`; a decode of the nine selector uses
  inside staking FDEs.
- Stubs (contracts only): allocator `0x6355830` (bump), `memcmp`/`memmove` (Python), dealloc no-op,
  `0x1680e80` (raises with the `&str`), drop `0x392ea10` no-op; arm 2 as in
  `RE-008-i3928-jailing-body-emulation` (rounds lookup `0x3be6f50`, weight builder `0x4224b30` empty,
  tracker insert `0x368fa30` recorded, `0x3676a30` returns none). The shared lazy cell `0x64f01d8` reads 0.
- Scope excluded: the gated set `0x64fdbb0` (`0x46e8b90`, not read by staking code), `0x3c35a10` past the
  selection, `0x3c377b0` and `0x4224b30` past their inline test (static classification only), unwind
  paths, byte identity.

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-protected-set-selectors-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, 6 byte-patch controls (~2 s)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test protected_set_selectors_115
sh $p/mutants.sh                    # 4 Rust model mutants must fail that test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` imports `../RE-008-i3928-jailing-body-emulation/emulate.py` (layout helpers, pinned by its
MANIFEST). The five statics `0x64fdb30..0x64fdbd0` are a writable window that starts from the file bytes
(24 zero bytes, state dword 3) with the RELATIVE initialiser pointers applied. `offline.log` holds the
output of these commands.

## Evidence

**Selectors with their initialisers (9 rows).** From the file state each first call goes through
`Once::call`, runs the initialiser and leaves the state word 0; a second call returns the same static
without allocating. Selector A: chain 1 -> `0x64fdb50` (4 keys), 2 -> `0x64fdb70` (4), 3 -> `0x64fdb30`
(4). Selector B: chains 1 and 2 as A; chain 3 -> `0x64fdb90` (5 keys), whose initialiser `0x46e7ec0` first
forces `0x64fdb30` and then collects its clone plus `66be52ec79f829cc88e5778a255e2cb9492798fd`. Chain 0
panics in both with the 13-byte `&str` `invalid chain` (`esi = 0x1b` is `13 << 1 | 1`; this settles the
"27-byte" reading left open in `RE-008-i3928-token-delegate-emulation`). Run on one machine, A(3) then
B(3) reuses the built `0x64fdb30` (1 + 3 allocations): B minus A is exactly the extra key, A minus B is
empty. All keys equal RE-015's static decode and `src/l1-shared/src/chain_ext.rs`. Instructions executed:
`0x46f3fc0` 58/58, `0x46f40b0` 23/23, `0x46e7ec0` 54/58.

**Site census (9 rows).** Every selector use that RE-015 lists inside a staking FDE, re-decoded:

| Site | FDE | Use | Selector |
| --- | --- | --- | --- |
| `0x3c3a634` | `0x3c3a3f0` | +0xd0 owner scan | A (`call [0x64e5be8]`) |
| `0x3c3a776` | `0x3c3a700` | validate_profile | A |
| `0x3c3c5ab` | `0x3c3c260` | arm 2 vote-target exemption | A |
| `0x3c3cc04` | `0x3c3c260` | arm 0 manual-unjail exemption | A |
| `0x3c35a2e` | `0x3c35a10` | jail_validator | B (`cmp sil,3`, state `0x64fdba8`) |
| `0x3c377c7` | `0x3c377b0` | ChangeProfile guard | B |
| `0x4224b4e`, `0x4224ca0` | `0x4224b30` | signer weights | B |
| `0x2c68da5` | `0x2c68bb0` | TokenDelegate | B (`call [0x64e7e80]`) |

**Jailing body with the real selector A (30 rows).** Owner keys from the selector are resolved to signers by
`0x451d7f0` over a `+0xd0` ring (owner `+0`, signer `+0x54`). Arm 0, signer `55` jailed and last unjailed
10 s earlier: the unjail succeeds (`0x1a2`, `55` released) exactly when the signer's owner is in the
chain's A set (sandbox key on chain 1, testnet key on 2, `5ac99df6…` on 3); otherwise `0x9f`. On chain 3
the owner `66be52ec…` gets `0x9f`. Arm 2: the vote on target `77` is dropped exactly for the same owners;
on chain 3 a vote against `66be52ec…`'s signer is counted.

**jail_validator (4 rows).** At `0x3c35b0d` the stack descriptor of `0x3c35a10` holds the B set: chain 3
has the five keys with `66be52ec…`; chain 0 panics.

Byte-patch controls (6/6 detected): selector B `cmp dil,3` -> 2 at `0x46f40b3` (3 rows), first key byte
of `0x46e87c0` at `0x46e8813` (5), extra-key byte `0x46e7fae` (3), tag-1 `jne` -> `je` at `0x46f3fe1` (the
uninitialised static is walked; halts), and the call at `0x3c3cc04` or `0x3c3c5ab` redirected to slot B
(`0x3c3cc06`/`0x3c3c5ad`, 2 bytes each): each flips exactly the row `chain3_wrapper`.

## Implementation and comparison

Finding: on Mainnet the staking code reads two different sets. Manual unjail and the vote-target check
read A (4 keys); jail_validator, the ChangeProfile guard, the signer weights and TokenDelegate read B
(A plus `66be52ec…`). `ValidatorLifecycleState` used `protected_validators` (B, as `src/hl-node`
fills it from `chain_wrapper_addresses`) for all of them, so a Mainnet validator owned by `66be52ec…`
was wrongly exempt from the unjail cooldown and from peer votes.

Model change: `manual_unjail` and `is_peer_target` now read `private_ip_exempt` (the A set, which
`src/hl-node` already fills from `chain_addresses`). No signature changes. Field docs in
`validator_lifecycle.rs` and `JailingState::exempt_validators` (`jailing.rs`) name the selector each
reads. Three tests that put an owner only in `protected_validators` and relied on it for unjail or vote
exemption now put it in both sets, as chains 1 and 2 have (A == B there).

Caller change: `src/hl-node/src/signers.rs` (the `0x2c172e0` path into `0x3c3c260`) filled only
`protected_validators`. It now also fills `private_ip_exempt` from `chain_addresses`, as
`src/hl-node/src/validators.rs` already did, and clears both afterwards. Its new test
`the_extra_mainnet_owner_can_be_voted_on_and_has_to_wait` checks on Mainnet that a vote against the signer
of `66be52ec…` counts while one against `5ac99df6…`'s signer is dropped, and that only the latter skips the
300 s unjail cooldown.

`tests/protected_set_selectors_115.rs` parses the selector rows into per-chain A and B sets, checks the
jail_validator rows equal B and the site census, and replays the 15 unjail and 15 vote rows through
`apply_jailing_action` with A in `private_ip_exempt` and B in `protected_validators`: 30/30 match. A
built-in negative control replays with B in both and must disagree on exactly the two `chain3_wrapper`
rows. `mutants.sh` kills 4/4: unjail reads B, vote reads B, no unjail exemption, no vote exemption.

## Results and limitations

- 52 rows: 9 selector runs, 9 census sites, 15 unjail, 15 vote, 4 jail_validator. 26 callees entered on
  target bytes, 6/6 byte controls, 30/30 jailing rows match the changed model, 4/4 mutants killed. No
  progress gate is requested and no byte window is added.
- The vote arm stubs the weight builder and the tracker as the jailing-body packet does; only the
  exemption decision is compared. `0x3c35a10`, `0x3c377b0` and `0x4224b30` beyond the set selection are
  covered by earlier packets with fixture sets.
- Not established: the gated static `0x64fdbb0` consumer semantics; the owner of `0x3c3a3f0`.
