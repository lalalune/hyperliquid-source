# RE-004 #3913: 18 fees windows compiled for the type or the names that #115 has

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Component: fees. No owner, denominator or gate changes.

## Question

Main matched these 18 windows with a body that was compiled for another type, or from a source with placeholder field names. The code is the
same; the texts behind the relocation fields are not. Which source gives both?

## Result

| windows | bytes each | body on main was compiled for | #115 and this packet |
| --- | ---: | --- | --- |
| 0x2758990, 0x3675190, 0x4d77470 | 287 | a pair with the keys `b`, `s` | a pair with the keys `s`, `r` (ScaledAndRawVlm) |
| 0x2899120, 0x3675070, 0x4d763d0 | 287 | a pair with the keys `b`, `s` | a pair with the keys `a`, `c` (AddCrossScaledVlm) |
| 0x2765680, 0x36a43a0, 0x5496c60 | 17 | newtype Question | newtype Discount |
| 0x28957b0, 0x469a340, 0x5479ac0 | 17 | newtype FpDecimal | newtype ScaledVlm |
| 0x2bdd310, 0x421ecc0, 0x57cdde0 | 17 | newtype TwapId | newtype RawVlm |
| 0x28b7cf0 | 679 | digits in place of eight field names | `fee_schedule`, `unrewarded_users`, `user_states`, `referrer_states`, `code_to_referrer`, `referral_bucket_millis`, `total_spot_fees_collected`, `trials_disabled` |
| 0x3d33bc0, 0x3d34830 | 145 | placeholder field names | `total_fees_collected`, `total_spot_fees_collected` |

All 18 bodies (2,844 bytes) equal #115 outside their 97 relocation fields. The 31 fields that reach a text reach the compiled text in #115. The bodies
are stored as compiled, with empty fields. `RE-004-i3913-fees-relocations-final` fills the fields; it lands together with this packet.

**Observed**: bytes, extents, key and type texts. **Inferred**: the struct names ScaledAndRawVlm and AddCrossScaledVlm; #115 has them in
the decoders of the same records, not at these windows.

## Source

- `pairs/`: the harness of `RE-004-node115-fee-skip-zero-pair-rmp` with the two pair types added.
- `newtypes/`: three one-field tuple structs that derive `Deserialize`, read by rmp-serde 1.3.0. The two structs read from single bytes
  (NonceSetDe, FeeRateMapSerde) are controls; their bodies are 114 and 125 bytes and match no window here.
- `keys.py`: puts the field names of #115 into two committed sources, `exchange_locus_wave6.rs` of `RE-009-i3923-abci-exchange-locus-wave6` and
  the harness of `RE-009-i3923-abci-rmp-serde-wave12`. Every old text has the length of the new one, and nothing else changes.
- `build.sh OUT` compiles all four with rustc 1.95.0, offline, from the vendored crates. `census.py --objects OUT` takes the bodies from the objects.

## Limits

- 0x2923ef0, 0x4227fe0 and 0x5b07dc0 (150 bytes, `NonceSetDe` read from a single byte) stay with the body of FeeRateMapSerde. The build here inlines less.
- The callees of 0x28b7cf0 are stand-ins of the wave 6 source. Their calls are bound to #115 by address.
- Some copies in #115 have the same text in another place; the text is compared, not its address.

## Reproduce

```sh
P=research/work-items/RE-004-i3913-fees-right-instances
CARGO_TARGET_DIR=/path/to/target $P/build.sh /path/to/objects
python3 $P/census.py --objects /path/to/objects
python3 $P/census.py --check
python3 -m unittest tests.test_fees_right_instances_115
```
