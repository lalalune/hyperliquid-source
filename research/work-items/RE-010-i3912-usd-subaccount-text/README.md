# RE-010 (3912): USD amount text with an optional `subaccount:` suffix

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: the captured binary was read, never run, and nothing touched the network.

## Result

Two complete `.eh_frame` `.text` FDEs, **1,052 B (984 B raw-equal)**, equal a rustc 1.95.0 rebuild of
`harness/` in every byte outside their 4-byte relocation fields (`offline.log`). Both were uncompared on main
when registered (shard `research/byte-windows/action-wire-usd-subaccount-text.json`).

| window | bytes | raw-equal | what | tag |
| --- | ---: | ---: | --- | --- |
| 0x44c83f0 | 707 | 668 | `usd_and_subaccount(&str) -> Result<(u64, Option<Address>), L1Err>` | action-wire |
| 0x3d715e0 | 345 | 316 | `Vec<&str>` `SpecFromIterNested::from_iter` over `core::str::SplitN<&str>` | action-wire, dependency rust-alloc |

```rust
pub fn usd_and_subaccount(s: &str) -> Result<(u64, Option<Address>), L1Err> {
    if s.is_empty() { return Err(L1Err::BadUsdAmount); }                     // tag 0x146
    let parts: Vec<&str> = s.splitn(2, "subaccount:").collect();
    let (amount, sub) = match parts.as_slice() {
        [amount] => (*amount, None),
        [amount, sub] => (amount.trim_end(), Some(parse_address(sub).map_err(|_| L1Err::BadSubaccount)?)), // 0xbb
        _ => return Err(L1Err::BadUsdAmount),
    };
    let d = text_to_decimal(amount)?;
    let v = scale_decimal_to_u64(&d, 2, 6)?;
    Ok((v, sub))
}
```

## Observations (from #115 bytes)

- 0x44c83f0 has no direct caller; it is reached through a GOT slot. It returns the shared 0x70-byte, 16-aligned
  `l1` error envelope with a `u16` tag (Ok at niche 0x1a2, Ok payload: u64 at +8, Option tag at +0x10, 20-byte
  address at +0x11). Unit errors 0x146 (empty text, or a part count other than one or two) and 0xbb (bad address).
- The literal at 0x7d2e90 is `subaccount:` (11 bytes), passed to `StrSearcher::new` (GOT, 0x167ff90). The
  searcher state is followed by a stored count of 2: `splitn(2, ..)`, not `split`.
- With two parts, the first goes through `trim_end` (direct call 0x44e55a0, registered elsewhere) and the second
  through a parser behind a GOT slot (0x150d640) whose error is dropped through its first word's vtable (consistent
  with `anyhow::Error`), then replaced by 0xbb.
- The amount goes to 0x43099f0 (text to decimal, GOT) and the 16-byte decimal to 0x421e9d0 with mode 2 and 6 digits
  (GOT); both are described by the l1-shared packets `RE-004-i3908-spot-amount-text-to-units` and
  `l1-shared-amount-wrappers-115`. Their errors are passed through unchanged.
- The Vec is freed with `_rjem_sdallocx` (jemalloc global allocator).

## Build devices (not claims about the node)

- `parse_address`, `text_to_decimal` and `scale_decimal_to_u64` are stubs with the observed signatures, compiled in
  other codegen units of a 256-unit library so the calls go through the GOT as in #115. Their bodies are not modelled
  (`got function differs` rows in `offline.log`); only the destinations are checked.
- `L1Err` models only the size, alignment, `u16` tag and the tags this function uses (pattern of
  `RE-004-i3908-b5-prices-at-precision/harness/l1/src/err.rs`); variant names are invented.
- Names `usd_and_subaccount`, `Address` and `Decimal` are ours. The 20-byte address type is a stand-in with the
  same layout.

## Negative control (logged)

- Indexing `parts[0]` / `parts[1]` under `match parts.len()` instead of the slice pattern gives 734 B
  (`offline.log`, control): the slice pattern is what loads the Vec pointer once, as #115 does.

## Not established

- The callers of the GOT slot and the action type whose field this parses (the 0x44c8xxx neighbours are
  UsdClassTransfer serializers, which suggests that action's `amount` text, but no caller was read).
- The real types of the address parser and its error.

## Reproduce

```sh
p=research/work-items/RE-010-i3912-usd-subaccount-text
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/packet.py --packet $p --verify
CARGO_HOME=$(mktemp -d) bash $p/rebuild.sh "$TMPDIR/usd-subaccount"
python3 tools/run_tests.py --only tests/test_usd_subaccount_text_115.py
```
