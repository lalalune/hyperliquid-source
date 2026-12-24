# RE-004 (#3908 p02z): node #115 ClaimRewards handler FDEs 0x54e2920 and 0x54e3030

- **Component**: assets (GitHub issue #3908, RE-004)
- **Target**: Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- **Coordinates**: ELF virtual addresses; bounds are exact .eh_frame FDEs (tools/fde_extents.py)
- **Build**: rustc 1.95.0 (59807616e 2026-04-14), --release --offline --locked, opt-level 3, overflow-checks, lto = "thin",
  harness l1 crate codegen-units = 256, tikv-jemallocator 0.6.0 global allocator, indexmap 2.10.0 / hashbrown 0.15.4 from
  src/node115-risk-spot-hold-release/vendor, L1Map from src/node115-base, harness crates forbid(unsafe_code)
- **Claim status**: the byte comparison is an observation; names and field meanings are inferences. The identity gate stays false.

## Result

2 complete first-party FDEs / 3,596 B, 0 differences outside relocation fields, from 2 distinct compiled bodies
(offline.log, windows.json). The relocation fields are the compiler's own relocations from the post-ThinLTO object; no value was
taken from the target.

| FDE | Bytes | Raw equal | Relocation bytes (sites) | Non-relocation bytes | Differences |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x54e2920..0x54e3026 | 1,798 | 1,692 | 128 (32) | 1,670 | 0 |
| 0x54e3030..0x54e3736 | 1,798 | 1,692 | 128 (32) | 1,670 | 0 |

**Not registered.** RE-004-node115-spot-claim-and-moves (abb30dec11) registered both extents from compiled source while this
packet was in preparation. The two bodies built here have the same SHA-256 as that packet's bodies (772faf75ca39...,
233a80f2fe1a...), so two independently written harnesses compile to the same code. The windows are listed in withdrawn.json;
census.py skips the overlap check for them and the comparison stays reproducible. No window is credited by this packet.

## Observations (target bytes)

- Signature: sret result (0x70 bytes, u16 tag at +0; tag 0x1a2 is success), state pointer, pointer to a 20-byte user.
- The first call goes through GOT slot 0x64e7a18 to 0x3c17fc0, the reward claim writer (modelled in
  src/node115-fees/src/reward_claim.rs; RE-004-node115-reward-writer). Arguments: the tracker at state +0x7d8 (0x54e2920) or
  +0x1348 (0x54e3030), a fresh stack copy of the user, and the spot metadata at state +0x90. A tag other than 0x1a2 is copied to
  the result unchanged.
- On success the returned vector of 16-byte (token, amount) rows is walked:
  - Token 0 gives price 0. Any other token is looked up in the L1Map at state +0x318 (metadata +0x288), falling back to
    SpotMeta::usdc_wei_per_base_sz (0x3c49360); this is the inlined body of 0x3c48800 (RE-023-i3924-spot-meta-price-override).
  - 0x3bfa910 is called with the ledger at state +0x80, the user, the token, 0, the amount and that price.
  - Token value: amount / 100 for token 0; otherwise the book price (0x3bf61d0 with the book at state +0x3ad8 or +0x4648) and
    the conversion 0x434f790, capped at 10^16 unless the token is 1 or its name equals a 4-byte constant. It must fit in i64
    (Result::unwrap at l1/src/qtys/mod.rs:847:1).
  - Value / 10,000 is added to +0x10 of IndexMap entry(user).or_default() at state +0x968 or +0x14d8 (IndexMap::hash 0x4ef4560,
    RawTable::find 0x4eff000, or_default 0x582c250), with the overflow alert 0x4524e40 at l1/src/qtys/impl_ntl.rs:683:1.
  - An event goes to the sink at state +0xb9b (0x3fbb2a0) or +0x7c0 (0x51fb310): a one-element user vector, the 12 bytes at
    state +0x60, a 32-byte hash (0x421dc00 from the byte at +0xb9a or +0x170a and the words at +0x28 and +0x08 when the u32 at
    +0 is 1, else zero) and event variant 17 (capacity-niche tag 0x8000000000000011) holding the token name (GOT slot
    0x64e5050) and amount / 10^wei_decimals (byte +0x49 of the 0x158-byte token row, l1/src/spot_meta.rs:119:33).
- The rows vector is freed and the result tag set to 0x1a2.
- The three panic Locations above were decoded from .data.rel.ro and the RELATIVE relocations of the node.

## Reconstruction (harness/)

- harness/l1/src/claim.rs: claim_54e2920 and claim_54e3030 (same source, other state fields).
- The context, event enum, sink, token name and hash boundaries follow RE-004-i3908-b15-token-credit-events, with event
  variant 17 added. The ledger, token value and user-row code follows the RE-004-i3908-p02v close/ harness.
- harness/l1/src/error.rs: an error stand-in with 0x1a2 variants, 0x70 bytes, 16-byte aligned, so Result<(), Error> and
  Result<Vec<(usize, u64)>, Error> put Ok at tag 0x1a2. Only the tag count, size and alignment are observed.

## Build devices (inferences that mattered)

- The writer takes the user by value (the node copies the 20 bytes to the stack before the call).
- other_get / other_contains / other_entry (totals.rs) are extra users of the IndexMap<User, Row> hash. Without them the hash is
  inlined into IndexMap::entry, which then is not imported into the handler and stays an out-of-line call (1,658 B instead of
  1,798 B). With them the hash stays out of line, as 0x4ef4560 is, and entry inlines (LLVM inline remark: cost 110, threshold 250
  in the close/ harness).
- codegen-units 16 and 1 for l1 were tried before that change and gave 1,658 B and 1,510 B. Not used.

## Unknowns

- Callee bodies behind the boundaries (0x3bfa910, 0x3bf61d0, 0x434f790, 0x421dc00, 0x421b2e0, 0x3fbb2a0, 0x51fb310) are not
  modelled here; their call sites are relocation fields.
- Names of the error variants and of the state fields are not recovered. Which generic instantiation owns which state layout is
  not established.

## Reproduce

    python3 research/work-items/RE-004-i3908-p02z-claim-rewards/census.py --verify
    python3 research/work-items/RE-004-i3908-p02z-claim-rewards/census.py --verify --rebuild
