# RE-004 #3908: spotSend's body 0x2bfd360 up to its balance check, run from #115 bytes

- Component ID: `assets` (issue #3908, remaining-work item "Follow one spot amount through #115":
  the step after the token row, from the request to the balance check)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: packet written on origin/main `9ec5f3d02e`
- Claim status: observation (emulated #115 bytes) plus differential comparison with `hl-node`'s
  `spot_send::send` and `usd::activation_fee`
- Scope included: `0x2bfd360` (FDE `0x2bfd360..0x2c0045a`, 12,538 B) from its entry to
  `0x2bfdc01`, the first instruction after the balance check `0x3bf4fa0` (FDE
  `0x3bf4fa0..0x3bf511a`) answered true, with every function reached on the way, among them the
  fee `0x2bfad60` (FDE `0x2bfad60..0x2bfb071`). The request comes from `0x2c00460`, which runs
  from #115 bytes as in [RE-004-i3908-spot-send-token-row](../RE-004-i3908-spot-send-token-row/README.md).
- Excluded: everything after `0x2bfdc01` (paying the fee `0x2bfc4e0`, the hold `0x3bf4b00`, the
  debit `0x3bfa910`, the credit `0x2c01920`, the event); the hashed variant of the vault map
  (`0x24cd450`); perpetual-dex user maps (zero dexes are built); byte identity and window
  registration. No gate change.

## Method

[emulate.py](emulate.py) runs `0x2c00460` in the shared interpreter `tools/x86_115.py` through the
machine of the two sibling packets, with the body stand-in removed: `0x2bfd360` and all it reaches
run from the target's bytes. As before, only libc (`memcpy`, `memmove`, `memset`, `bcmp`,
`memcmp`), the allocator and the scaler `0x421e9d0` (vetted evaluator, `x86_115` has no 128-bit
multiply) are served by Python. Two additions, both in this packet only (`tools/` is unchanged):

- `.data` is a writable copy (relocations applied), so the two `LazyLock` defaults the body reads
  (`0x64fd958`, Once state `0x64fd9a8`, init `0x3d25c00`; `0x64fd9b0`, Once `0x64fd9f0`, init
  `0x3d1e770`) are initialised by the target's own `Once::call` (`0x5c87d50`) on first use.
- The run stops at `0x2bfdc01` and reads the fee (`[rsp+0x138]`), its flag (`[rsp+0x40]` bit 0)
  and the path byte (`[rsp+0x94]`) from the body's frame. The captured binary is never executed.

The exchange is built in emulated memory, zero outside these fields; every read of the exchange
is logged and a read outside the list halts the run (`FIELDS` in emulate.py):

| Exchange offset | Layout used | Reader |
| --- | --- | --- |
| `+0x42ac` | spot sends off (byte) | `0x2bfd49d` |
| `+0xa18`/`+0xa20`/`+0xa28` | vaults: `i64::MIN` selects the B-tree; leaf keys 20 B at `+0x7f0`, length `+0x8ce` | `0x2bfd521` |
| `+0x80`/`+0x88` | `Option<usize>` native token | `0x2bfd8c7` |
| `+0xb0`/`+0xb8` | token rows (`0x158` B); row `+0x10` freeze set `Some`, root `+0x18`, height `+0x20` (leaf keys 20 B at `+8`, length `+0xe6`); row 0 `+0x12c`/`+0x12d` `Option<Address>` | `0x2bfd6db`, `0x3c49440`, `0x2bfaffb` |
| `+0xd8+0x1b8` | excluded tokens (B-tree of `u64`) | `0x3c07600` |
| `+0xe0`/`+0xe8`, `+0x170`/`+0x178` | token -> outcome (`IndexMap`, entries 24 B, key `+8`, value `+0x10`; one entry), outcome entries | `0x3c07687` |
| `+0x3f0` | spot users: `IndexMap<Address, _>`, entries `0x70` B (key `+0x58`; balances B-tree tag/root/height at `+0`/`+8`/`+0x10`, leaf keys `u64` at `+8`, values `(total, hold, _)` 24 B at `+0x60`, length `+0x16a`), table `+0x408`, seeds `+0x428`/`+0x430` | `0x4716cc0`, `0x2bfaf17` |
| `+0x968` | per-user records: `IndexMap<Address, _>`, entries `0x60` B (key `+0x48`, mark at `+8+0x3e`), table `+0x980`, seeds `+0x9a0`/`+0x9a8` | `0x2a8a770` |
| `+0x7c8`/`+0x7d0` | perpetual dexes (`0x510` B each); 0 built | `0x2bfae25` |
| `+0x4268`, `+0x37da` | limit and off switch of the USDC path to the EVM | `0x2bfdb2d` |

Maps with two or more entries get a hashbrown table of 8 buckets whose control bytes come from
the target's own hash functions (`0x4717440` for `+0x3f0`, `0x2b6e540` for `+0x968`) run on the
seeds stored in the map, so the probes `0x3ee69c0`/`0x26fe6d0` find the entries where #115 would.

Corpus ([states.tsv](states.tsv), [cases.tsv](cases.tsv), 1,654 rows): 5 token names x 8
amounts x 17 receivers on the base state (sender with USDC 10 (1 on hold), ABC 5.00, BIG with
`u64::MAX`/`u64::MAX - 1`; one known receiver), then 6 (token, amount) pairs x 7 receivers on 23
other states (mark set, records empty or hashed, sender alone, no users, three users, native ABC
or USDC, vaults, freeze sets, excluded or outcome-linked token, switch, row 0's address as
receiver or sender, EVM limit), and 8 rows with senders of families 1, 3 and 0.

## Observations (emulated #115 bytes)

Order of the body's exits on the spotSend path (kind 3, byte `+0xb0` = 0):

1. `0x108` if `+0x42ac` is set.
2. `0xed` if the receiver equals the sender.
3. `0x1c` for a vault (B-tree at `+0xa18`) and for `ff..ff`; `fe ff..ff` passes.
4. `0x171` if `0x3c07600` finds the token: in the excluded set, or linked to an outcome at
   `+0xe0`. From spotSend this is reachable only for `USDC` and `PURR`: an excluded or linked
   index named by identifier is already a lookup miss (`0x107`).
5. `0x171` for a receiver in `[0x30‖0.., +1,000,000)`, `[0x31‖0.., +1,000,000)` or
   `[0x32‖0.., +99,999)` (`0x421a740`, end exclusive).
6. `0x16e` if the token's freeze set holds the sender (inline B-tree search) or the receiver
   (`0x3c49440`).
7. The token's system address (`0x20`, eleven zeros, the index big-endian; `0x22`x20 for the
   native token) leads to the EVM path. For token 0 the value from `0x3bf4c30`/`0x3c00800` plus
   the amount must fit `u64`, stay at most `+0x4268`, and `+0x37da` must be 0, else `0x27`; any
   other token goes straight to the balance check (path 1).
8. `0x15f` for `0x22`x20 (when it is not the token's own address) and for the family
   `[0x20‖0.., +99,999)`.
9. The fee `0x2bfad60(exchange, sender, receiver)`, then `0x106` unless hold + amount <= total
   without overflow (`0x3bf4fa0`; a missing user reads the lazy empty default, so only 0 passes).

Fee `0x2bfad60` (returns fee and a flag): 0 for a receiver of families 1 to 3; if the sender's
record mark (`+0x3e`) is set, straight to the charge; otherwise 0 for a receiver in a perpetual-dex
or the spot user map, for `0x22`x20, or of family 0, and 0 with flag 1 when the *sender* equals
row 0's `Option<Address>` at `+0x12d` (`0x2bfb013` reloads the sender pointer from `[rsp+0x40]`;
a receiver equal to it is charged); the charge is 0 for a sender of families 1 to 3, else
1,000,000. On the spotSend path the receiver test for families 1 to 3 is dead: step 5 has refused
them (the byte-patch control on it, `0x2bfad78`, changes no row, so the control was moved to the
sender's test at `0x2bfadd8`). A missing record reads the lazy default (mark 0).

A sender equal to the token's system address takes path 2 (`0x2bfdb44`): the fee is computed the
same way and, when it is not 0, `0x2b6e200` is called on the record map before the balance check.

Outcome mix: 459 passed (23 to the EVM, 2 on path 2), 413 `0x15f`, 324 `0x106`, 179 `0x171`, 68
`0xac`, 45 `0x27`, 42 `0x1c`, 42 `0x108`, 36 `0xed`, 28 `0x107`, 18 `0x16e` (summary.json).

## Comparison with hl-node

`spot_send_body_checks_follow_0x2bfd360` in `src/hl-node/src/spot_send.rs` reads the two TSV files
and runs `send` on the same state. 1,108 rows are compared and agree: 784 tags, 49 passes whose
balance rows move by the units (sender total - units, receiver total + units), 217 with a fee where
hl-node refuses the block ("fee for a new account is not implemented") and `usd::activation_fee`
equals the #115 fee, 15 EVM transfers hl-node refuses, 41 rows where #115 answers `0x106` or
`0x27` to the token's system address and hl-node refuses the EVM transfer first (documented in
RE-010-i3929-spot-send), and 2 path-2 rows where only the fee is compared. 546 rows are in states
with fields hl-node does not store (freeze sets, excluded or outcome-linked tokens, the switch,
row 0's address, the EVM limit) and are counted, not compared.

The counts above are from before [RE-004-i3908-spot-token-actions-block](../RE-004-i3908-spot-token-actions-block/README.md). hl-node has since stored freeze sets, outcome tokens and the switch,
and 1,444 rows are compared.

Mutation controls on hl-node (offline.log): eight one-line changes each fail the test, among them
family 3's end 99,999 -> 100,000, family 1's end, the token-system end, ignoring the sender's mark,
dropping the sender exemption, `<=` -> `<` in `spot_hold_fits_total`, dropping the vault check and
the `0x171` receiver check.

## Controls

`emulate.py --self-test` patches 16 target bytes; each changes `cases.tsv` or halts: in
`0x2bfd360` the switch, the `0xed`, `0x1c`, `0x16e`, `0x15f`, `0x27`, `0x106` tags, the kind
compare, the native tag and the system prefix; in `0x2bfad60` the sender family, the mark test, the
amount 1,000,000 and the one-user fast path; in `0x3bf4fa0` the `setbe` and the key compare.

## Reproduce

```sh
P=research/work-items/RE-004-i3908-spot-send-body-checks
python3 $P/verify.py
python3 -m unittest tests.test_assets_spot_send_body_checks_115 -v
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib spot_send
(cd $P && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the outputs. Python 3.12.3, rustc 1.95.0.

## Limits and next step

Hashed vaults (`0x24cd450`), perpetual-dex user maps, B-trees deeper than one leaf and the request
byte `+0xb0` (always 0 from `0x2c00460`) are not exercised; neither is a non-zero `+0x30` field
(static: it gives `0x171` unless the receiver is of family 0). The names of row 0's `+0x12c` field
and of the record mark are not known. Next: run past `0x2bfdc01` (fee payment `0x2bfc4e0`, hold
`0x3bf4b00`, debit `0x3bfa910`, credit `0x2c01920`) so the balance rows come from #115 too.
