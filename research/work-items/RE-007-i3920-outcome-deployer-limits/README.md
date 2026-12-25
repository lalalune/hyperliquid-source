# RE-007-i3920: outcome deployer limits (node #115 0x2f175e0)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue 3920 (dex-registry part list). Independent Rust under MIT.

## Result

One newly registered window, compiled from source with rustc 1.95.0 (opt-level 3, codegen-units 16, ThinLTO, overflow checks)
and compared with node #115:

| Window | Bytes | Raw equal | Component |
| --- | ---: | ---: | --- |
| `0x2f175e0..0x2f177f2` | 530 | 519 | info-api |

The compiled body has the node's length and agrees with it outside the three relocated fields recorded in `census.json`.
Each relocated field of the node body points at a function or GOT slot of the matching kind (operand check of
`RE-008-alt-state-decoders/census.py`):

| Offset | Kind | Node target |
| --- | --- | --- |
| +0x67 | GOTPCRELX | memcmp import slot 0x64dfb50 |
| +0x114 | PLT32 call | 0x4554ae0 `VecDeque::binary_search_by` (registered rust-alloc dependency window) |
| +0x1ef | PLT32 call | 0x3ddbac0 rayon `bridge::Callback` callback (10 direct callers in the node) |

The numbers are in `offline.log` (clean build, `build.py --write`, `--verify --rebuild`, `--verify`).

## Observations

- No direct caller. The only pointer to it is GOT slot 0x64e7080 (`.rela.dyn` RELATIVE addend 0x2f175e0), used by two
  calls in an info-api handler closure (0x2a3f9ef, 0x2a3fa66). Each call follows a GOT call through 0x64e7078 that returns a
  Result whose Ok tag is 0x1a2; the caller copies the 20-byte Ok payload to its frame and passes a pointer to it in rdi, with
  the state pointer in rsi. The result comes back in rax:rdx.
- The body copies the 20 bytes behind rdi to its own frame and looks that copy up in the map at state+0x140, which has the
  L1Map layout used by the exchange deploy-limit check 0x3c0a180 (RE-010-node115-exchange-outcome-deploy-limit): first word
  1<<63 selects the inlined `reeMap search (keys at node+0x378, 20-byte memcmp, values stride 0x50, length u16 at +0x456,
  edges at +0x458); otherwise the sorted VecDeque path calls 0x4554ae0 (rows 0x68, value at row+0x18). The u64 at value+0x38
  is used, 0 when absent. First result: (state+0x190).saturating_sub(that).
- The second result is (state+0x1a0).saturating_sub(n), with +0x1a0 loaded before the call: n is a rayon count over the
  slice at state+0x98/+0xa0 (Vec at +0x90). The helper 0x3ebdf70 reached from 0x3ddbac0 walks 160-byte rows and counts those
  whose byte at +0x78 is set and whose 20 bytes at +0x79 equal the address, with an overflow-checked increment: an
  `Option<Address>` compared with `Some(address)`. The consumer passed to the callback has three words, which rayon builds for
  `map(..).filter(..).count()` (a plain `filter(..).count()` gives two).
- The neighbouring serializer 0x2f170f0 (registered, info-api) writes the keys nDailyOutcomesRemaining and
  nActiveOutcomesRemaining, which names the two results.

## Inferences

- Source shape (harness/b/src/main.rs): `deployer_limits(deployer: Address, st) -> OutcomeDeployerLimits` with
  `let used = st.deployed_today_by(deployer); daily = max_per_deployer_per_day.saturating_sub(used);
  active = max_active_per_deployer.saturating_sub(st.active_for(&deployer) as u64)`.
- What fixed the bytes (lab observations while building the harness; not separate evidence):
  - the lookup helper takes the address by value and lives in another crate (harness/st): only then does the frame copy
    of the address survive, with the original pointer captured by the rayon closure;
  - the active limit is the receiver of `saturating_sub` with the count as its argument, so the field is read before the call,
    while the daily limit is computed from a separate `used` binding;
  - `map(|o| &o.deployer).filter(..).count()`, and two other users of `active_for` so that the rayon callback is a shared
    out-of-line instance;
  - an L1Map::get_mut user (`record_deploy`) so that `VecDeque::binary_search_by` stays out of line, as in RE-010.
- Owner: info-api, by the same reference-chain rule (rule R of RE-007-node115-dex-registry-outcome-owners) that moved the
  GOT-called neighbours 0x2f17210 and 0x2f173b0 (slots 0x64e7068 and 0x64e7070) to info-api. The state it reads is the outcome
  deployment state of the exchange check 0x3c0a180; if that state's methods are later credited to their defining component,
  this window moves with them.

## Unknowns

- Real names and the remaining fields of the state struct, the deployer record and the 160-byte outcome row (padding here).
- The info-api caller closure, 0x3ddbac0 and 0x3ebdf70 are not reproduced or credited by this packet.

## Files

- `harness/`: workspace (`st` state crate, `b` binary with `deployer_limits`), vendored rayon 1.10.0 / rayon-core 1.12.1 paths.
- `build.py`: `--write OBJDIR`, `--register`, `--verify [--rebuild OBJDIR]`.
- `bodies.bin`, `census.json`, `plan.json`, `offline.log`, `MANIFEST.sha256`. Test: `tests/test_outcome_deployer_limits_115.py`.
