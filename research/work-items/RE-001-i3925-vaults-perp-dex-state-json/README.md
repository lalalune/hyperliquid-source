# RE-001-i3925-vaults-perp-dex-state-json: node 115 per-dex state JSON serializer (totalVaultEquity, leadingVaults)

- Component: `vaults` (issue 3925). Target: Linux x86-64 hl-node 115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs.
- Static analysis only; no captured program was executed, no network access to Hyperliquid.
- Source: independent MIT Rust in `harness/` (serde 1.0.229, serde_json 1.0.154, rmp-serde 1.3.0,
  tikv-jemallocator 0.6.0, rustc 1.95.0, opt-level 3, overflow checks, thin LTO), built from the
  wave2 serde census harness manifest. `PerpDexState` and `Outer` are our names, not recovered ones.

## Result

One complete `.text` FDE, `0x2f13010..0x2f13175` (357 B), newly registered (no registered window
overlapped it before this packet). **Relocation-qualified, not raw-equal**: 321 raw-equal bytes,
36 relocation bytes in 9 fields, 0 non-relocation differences. The masked body occurs exactly once
in `.text`. Negative controls: all 321 single-bit flips outside relocation fields and all 9 relocation
fields shifted by +8 are rejected; a truncated body is rejected.

| Metric | Value |
| --- | ---: |
| New windows | 1 (357 B) |
| Raw-equal bytes / relocation bytes | 321 / 36 |
| Raw-equal windows added | 0 |

## Evidence (observation unless marked)

- The rebuilt `<PerpDexState as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>>` body
  equals the target outside relocation fields (`verify.py --rebuild`, `offline.log`).
- Relocation destinations read from the target: key literals `totalVaultEquity` (`0x452490`),
  `perpsAtOpenInterestCap` (`0x64415e`), `leadingVaults` (`0x644174`); `serialize_entry` windows
  `0x2ebfd30`, `0x2ec6df0`, `0x2ec1690` (already registered by other packets); GOT slot `0x64e0b08`
  (serde_json error constructor call); `RawVecInner::reserve::do_reserve_and_handle` `0x2ef3770` (twice).
- Field layout from the target: the value at +0x18 is always written; the field at +0x20 is skipped
  when the word at +0x30 is zero; the field at +0x00 is skipped when the word at +0x10 is zero.
- Callers: `0x2f13010` is called only from `0x2ec10cc` and `0x2ec1116` inside `serialize_entry`
  `0x2ec0ff0`, which is called only from `0x2f13524` in FDE `0x2f134b0` (284 B, unregistered),
  right after loading the 13-byte key `perpDexStates` (`0x6441cf`); the same FDE writes the key
  `userState` (`0x6441c6`) first.

**Inferences.** (1) `totalVaultEquity` is an f64 written as a quoted decimal: `0x2ebfd30` tail-jumps
to the binary64 formatter described in RE-015-node115-perp-dex-limits-response. (2)
`perpsAtOpenInterestCap` is a `BTreeSet<String>` skipped when empty: its writer `0x2eb07a0` reads root,
height and length and opens a JSON array, and the 0x118 edge offset fits 24-byte keys. (3)
`leadingVaults` is a `Vec<AddressName>` skipped when empty: `0x2ec1690` calls the registered
AddressName serializer `0x2ed8b10`. (4) `0x2f13010` serializes each element of a `perpDexStates` array
inside a `{userState, perpDexStates}` response (webData-style; which request owns it is not proven).
Only the struct body is compared; the harness value types are stand-ins whose own bodies were not compared.

Lane note: the record carries vault fields (`totalVaultEquity`, `leadingVaults`) and is registered
under `vaults`; it sits in an info response, so `info-api` may also claim it.

Harness note: `main()` also reserves `Vec<u64>`, `Vec<u32>`, `Vec<u16>` and a 3-byte-array vector so
that `do_reserve_and_handle` keeps its element-size and alignment arguments as in the target; in a first
harness with only byte vectors the compiler specialised that call and the body did not match.

## Unknowns

Upstream type and field names beyond the JSON keys; the parent FDE `0x2f134b0` and `serialize_entry`
`0x2ec0ff0` are not compared here; no raw placement of the 9 relocation fields. No gate change.

## Reproduce

```sh
(cd research/work-items/RE-001-i3925-vaults-perp-dex-state-json && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-001-i3925-vaults-perp-dex-state-json/verify.py
python3 research/work-items/RE-001-i3925-vaults-perp-dex-state-json/verify.py --rebuild --callers
python3 research/work-items/RE-001-i3925-vaults-perp-dex-state-json/register.py
python3 -m unittest tests.test_vaults_i3925_perp_dex_state_json_115 -v
```

`verify.py` without flags checks the committed `bodies.bin` and `records.json` against the target
(no compiler). `--rebuild` needs `cargo +1.95.0` and the locked crates. `offline.log` holds the outputs.
