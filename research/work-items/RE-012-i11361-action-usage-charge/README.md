# RE-012 #11361 · Every admitted action charges its weight to the usage row that userRateLimit reads

- Component ID: action-wire replay admission (`src/action-wire/src/replay.rs`) and hl-node
  HTTP server (request 21 `userRateLimit`)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `5de5e7f0fb` (origin/main)
- Claim status: observation (the emulated ordinary branch of both bodies, the reader offsets,
  the one-byte controls), inference (that no later write in the dispatch resets row +0x08; the
  names)
- Scope included: the ordinary branch of `0x54848e0` and `0x54851a0` from the expiry test to
  the dispatch call; the map and row word that `0x2a8a600` and `0x2b91990` read. Excluded: the
  dispatch bodies `0x55f4d60` / `0x55f4760`, the or_default body `0x582c250` and the hash and
  probe bodies (hooked), and any writer of row +0x08 outside these two bodies other than the
  expired-action paths already modeled in action-dispatch `callers.rs`.

The ELF was read as data; nothing was executed.

## Question

[RE-012-i11361-user-rate-limit-fields](../RE-012-i11361-user-rate-limit-fields/README.md)
showed that `nRequestsUsed` is `max(row+0x08 - row+0x28, 0)` for the row that `0x2a8a600`
returns, and left open where row +0x08 is written. The action-wire model
`ReplayAdmission::admit` charges row +0x08 only for an expired action (weight times five). Its
evidence, [expiry.py of RE-005-node115-action-signing](../RE-005-node115-action-signing/expiry.py),
stops at the ordinary branch (`0x5484e05`, `0x54856c5`) and says that what follows is outside
the probe. What does the ordinary branch do to the row before dispatch?

## Evidence

[`verify.py`](verify.py) reuses the interpreter of `tools/action_wire_nonce_admission_115.py`
and the prepared stack of expiry.py, enters at `0x5484b6b` (+0x8c0 for the second body) and
runs to the dispatch call. The weight dispatcher `0x36c5a80` and the nonce wrapper `0x4228310`
run from #115 bytes. The hash `0x4ef4560`, the probe `0x4eff000` and `Entry::or_default`
`0x582c250` are hooks that check their arguments and return a present row or, for a vacant
entry, the zero row that `Default` builds. [`ordinary.tsv`](ordinary.tsv) has 26 rows and
[`observations.txt`](observations.txt) is the full output.

1. The ordinary branch (`0x5484e05`/`0x54856c5`) calls the weight slot `0x64e4f20` on the
   action at input +0x10, hashes the signer at stack +8 with the keys at map +0x38/+0x40,
   probes the table at map +0x18 and calls `0x582c250` with an entry whose map is
   exchange +0x968 (first body) or +0x14d8 (second body).
2. It adds the weight to row +0x08 with saturation (`0x5484ecf` `add rbp, [rax+8]`, two
   `cmovae`, store `0x5484ee2`) and copies the 12-byte clock at exchange +0x60 to row +0x30
   (`0x5484ef0`, `0x5484ef3`). Then it calls the dispatch (`0x5484f4d` -> `0x55f4d60`,
   `0x548580d` -> `0x55f4760`) with exchange, signer and action as arguments.
3. Rows: no expiry, expiry equal to now, later, and `u64::MAX` all reach the dispatch with
   row +0x08 = old + max(1, count) (7 + 3 = 10; counts 0 and 1 give 8); a vacant entry starts
   at zero (3, and 1 for count 0); the sum saturates at `u64::MAX` in three ways. The control
   row with an earlier expiry returns 0xd0 with 7 + 5 * 3 = 22, as in expiry.tsv. Both bodies
   give the same values.
4. Reader side, same map: `0x2a8a600` reads length +0x14e8, entries +0x14e0 (= map base +8),
   hash keys +0x1510, entry stride 0x60 and returns entry +8; `0x2b91990` calls it at
   `0x2b919bd` and reads row +0x08 and +0x28 (`0x2b91aec`, `0x2b91af0`). The emulated writer
   uses the same base (+0x14d8) and the same key position.
5. Controls: each one-byte change to the charge is detected (the add made a `mov`, the store
   moved to +0x10, the stamp moved to +0x40; 11, 11 and 12 of 26 rows change, in each body).

## Result

For each admitted action whose expiry is absent or not earlier than the block time, #115
charges `max(1, weight count)` (the 0x36c5a80 weight) to the signer's usage row +0x08 and
stamps the block clock at +0x30, before it dispatches the action. An expired action is charged
five times the weight and rejected with 0xd0. Row +0x08 is the request count from which
`userRateLimit` derives `nRequestsUsed` and `nRequestsSurplus`.

## Rust changes

- `src/action-wire/src/replay.rs`: `ReplayAdmission::admit` charges the weight and stamps the
  clock on the ordinary path too. The test `expiry_follows_nonce_admission_in_both_callers`
  now expects the ordinary charge for the rows of expiry.tsv that reach the ordinary branch, and
  `ordinary_actions_charge_their_weight_before_dispatch` replays the 26 rows of ordinary.tsv.
  Before the change both tests fail (`left: 7, right: 10`).
- `src/hl-node`: the replay ledger now records the charge of every executed action, and
  `/info` answers `userRateLimit` from it through the info-api writer for arm 22:
  `cumVlm` = total / 100, `nRequestsUsed` = max(charged - reserved, 0), `nRequestsCap` =
  10000 + total / 100, `nRequestsSurplus` = max(reserved - charged, 0). The total is the
  scaled volume of the user. In this engine that is the Main perp volume and, since
  [RE-004-i3913-node-fees](../RE-004-i3913-node-fees/README.md), that of spot
  trades. The third fill amount that `0x2b91990` sums over the
  perp DEXes (row +0x60, written at `0x4489f1d`) is zero on Main because its scale is 0.0
  (`fill_scales(Main)` in node115-fees). The reserved weight was zero then. hl-node now runs
  `reserveRequestWeight` and reports what it added
  ([RE-010-i3924-reserve-request-weight-blocks](../RE-010-i3924-reserve-request-weight-blocks/README.md)).

## Reproduce

Linux x86-64, Python 3.12.3, from the repository root:

```sh
p=research/work-items/RE-012-i11361-action-usage-charge
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/observations.txt" -
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/action-wire/Cargo.toml --test replay
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/hl-node/Cargo.toml user_rate_limit
```

## Limits

- The dispatch bodies are not run. That no later step of an admitted action lowers row +0x08
  is an inference from the reader and from the absence of a subtraction in these two bodies;
  other writers of the row through the generic `0x582c250` (83 call sites) are not enumerated.
- HIP-3 DEX volume is not executed by hl-node; its replies stay correct only because blocks
  that contain it are refused. Row +0x28 has a packet of its own (linked above).
- No byte window is registered and no progress gate is requested.
