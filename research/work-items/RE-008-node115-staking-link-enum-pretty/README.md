RE-008: staking-link enum pretty JSON serializer 0x5363ff0

Target: Linux x86-64 hl-node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only.

## Observations (from the binary)

- 0x5363ff0..0x5364338 (840 B, one complete FDE) has one direct caller, 0x50083bd (not yet registered).
- It switches on the byte at +0 of a 21-byte value and passes +1 as a 20-byte slice with a 42-byte stack buffer
  to the shared hex writer 0x4e1c140, so the value is a tag byte plus a 20-byte address.
- Variant names and lengths passed to serialize_struct_variant 0x5325580: tag 0 Requested (9 bytes of the
  RequestedTradingUser literal at 0x92486a), tag 1 TradingUser (11, 0x924873), tag 2 StakingUser (11, 0x92487e).
  Field keys passed to serialize_key 0x510d230: staking_user (0x9246d4) for tags 0 and 1, trading_user
  (0x9246e0) for tag 2. The writer stores ': ' (PrettyFormatter) into a Vec-backed writer and ends with
  SerializeStructVariant::end 0x5438fc0.
- The value type is the one written for user_to_staking_link2 (41-byte rows = 20-byte key + this 21-byte
  value); that field writer 0x5363c20 is registered under staking (RE-008-i3928-link-pretty), so this window
  is attributed to staking.

## Reconstruction

harness/ is RE-002-i3929-p12-vote-action-pretty-json/harness with one addition in src/main.rs:

    #[derive(Serialize)]
    pub enum StakingLink {
        Requested { staking_user: Address },
        TradingUser { staking_user: Address },
        StakingUser { trading_user: Address },
    }

used through serde_json::to_vec_pretty over Vec<(Address, StakingLink)> and BTreeMap<Address, StakingLink>.
Address is the crate's 20-byte wrapper whose Serialize calls the shared serialize_raw hex writer.
The type name StakingLink is ours; variant and field names come from the target literals. Rust 1.95.0,
opt-level 3, overflow checks, ThinLTO, codegen-units 16 (the harness profile).

## Result (offline.log)

- 840 bytes: 744 raw equal, 100 relocation bytes, 740/740 equal outside relocations (matches outside
  relocation fields). Every relocation resolves: the four callees above, string literals compared byte for
  byte, and two serde_json Location records (ser.rs:747:42 and ser.rs:664:42).
- Negative control (verify.py --control, an extra u8 field in the first variant): 891 bytes, not 840.

## Unknowns

- The original Rust type name and module; the caller 0x50083bd and its container type are not reconstructed.

Run: python3 research/work-items/RE-008-node115-staking-link-enum-pretty/verify.py (and --control).
