# RE-002-node115-concrete-crates-wave17-census

Wave-17 concrete crates.io dependency census (`tokio 1.53.1`, `h2 0.3.26`, `hyper 0.14.29`, `http 0.2.12`, `bytes 1.11.1`, `futures-util 0.3.31`, `rayon 1.10.0`, `rayon-core 1.12.1`, `crossbeam-deque 0.8.5`, `chrono 0.4.38`, `primitive-types 0.12.2`) for Linux x86-64 `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Strictly dependency-tagged ONLY (`vendored-crates:<crate>`, `component: "foundation"`, zero first-party credit, Wave-17 prefix `node115-conc-w17-`).

## Summary

- **Windows**: `295` complete `.eh_frame` `.text` FDEs (`0` overlaps, `0` relaxations)
- **Total bytes**: `111,547 B` (`+0.13324%` of `.text`)
- **Raw-equal bytes**: `101,110 / 111,547 B` (`90.64%`)
- **Unique templates**: `56` deduplicated into `bodies.bin` (`23,618 B`)
- **PIE `.data.rel.ro` `Location` ELF gate**: `128` FDEs / `60,006 B` direct `Location`-proven, `0` first-party path leakage
- **Toolchain & Profile**: `rustc 1.95.0 (59807616e 2026-04-14)`, workspace `.rlib` + `bin`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`, `--offline --locked`

## Breakdown by Crate

| Crate | Windows | Bytes |
|---|---:|---:|
| `http` | 68 | 30,462 B |
| `rayon-core` | 44 | 19,349 B |
| `tokio` | 60 | 18,419 B |
| `h2` | 55 | 13,989 B |
| `rmp-serde` | 6 | 10,041 B |
| `hyper` | 9 | 4,722 B |
| `serde_json` | 6 | 3,312 B |
| `futures-channel` | 10 | 3,047 B |
| `bytes` | 5 | 2,505 B |
| `primitive-types` | 17 | 1,974 B |
| `crossbeam-deque` | 7 | 1,947 B |
| `futures-util` | 8 | 1,780 B |

## Peer records at Wave 17 FDEs

`RE-010-alt-action-serializers/comparison.json` lists nine Wave 17 FDEs as its own
`Serialize for Address` and `Serialize for EthTxHash` (records 310, 311, 1177, 1178, 1180,
1181, 2200, 2201, 2350). Its bodies equal this census's unlinked primitive-types bodies
(`a8dbe7ed…` for H160, `a0460c5b…` for H256). Its `hex.rs` is an independent stand-in for
impl-serde, so equal bodies do not settle ownership. Observed in #115:

| FDE | Bytes | Hash bytes N | RE-010 record | Registry |
|---|---:|---:|---:|---|
| `0x24a57d0..0x24a5842` | 114 | 20 | 310 | nested |
| `0x24a5850..0x24a58c2` | 114 | 20 | 311 | nested |
| `0x41fa0b0..0x41fa12e` | 126 | 32 | 1177 | top |
| `0x41fa130..0x41fa1ae` | 126 | 32 | 1178 | nested |
| `0x4200500..0x4200572` | 114 | 20 | 1180 | top |
| `0x4200580..0x42005f2` | 114 | 20 | 1181 | nested |
| `0x537f700..0x537f772` | 114 | 20 | 2200 | top |
| `0x537f780..0x537f7f2` | 114 | 20 | 2201 | nested |
| `0x57c10b0..0x57c112e` | 126 | 32 | 2350 | nested |

- Each FDE zeroes a 2 + 2N byte stack buffer and calls `to_hex_raw(buffer, 2 + 2N, &self.0, N, false)`
  (`mov esi, 2+2N; mov ecx, N; xor r8d, r8d; call [rip+GOT]`). The GOT slot `0x64e4d08` has an
  `R_X86_64_RELATIVE` addend `0x2eabb50`: impl-serde 0.4.0 `to_hex_raw` (`node115-vendor-2eabb50`,
  398 B). It cites `z_vendor/impl-serde/src/serialize.rs` lines 41, 47, 52, 56, 57 and 62.
  RE-010 records this operand (offset 63 at `0x24a57d0`) as its own `hex::to_hex_raw`.
- No FDE cites a `Location`. The other callee is a vendored `rmp::encode::str::write_str`.
- These are `impl_fixed_hash_serde!` bodies for 20- and 32-byte hashes. Unknown: the bytes
  cannot show whether a first-party newtype wraps the hash at the callers. Inference: rmp-serde
  1.3.0 `serialize_newtype_struct` forwards to the inner value, so a derived newtype adds no
  code here.

`census.py` skips a peer record only when the registry names it in a Wave 17 window's
`prior_candidate` chain. The named record must have:

- the same pinned evidence file;
- the same FDE and target digest;
- the same source offset and body digest;
- archived bytes in a pinned file that hash to that digest.

An equal body alone stays occupied. The named placement is what RE-010 `rebuild.py`
`window()` writes for that record. It is the top-level `prior_candidate` of the three
windows this census registered. Under the six windows that `RE-002-i3929-vendor-peer-relocations`
linked, it sits beneath the census placement. RE-010's records (2026-12-17) are later than
this census (2026-11-29). Here `prior_candidate` names the other candidate the registry did
not keep. `--verify` re-derives the facts above. It also requires the applied exemptions to
be exactly these nine FDEs.

## Verification

```bash
sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_concrete_crates_wave17_census_115.py -v
```
