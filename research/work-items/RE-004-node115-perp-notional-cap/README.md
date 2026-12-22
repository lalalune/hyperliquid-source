# RE-004: node 115 perp notional cap 0x3d19870 (545 B, relocation-qualified match)

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x3d19870..0x3d19a91 | 545 B | 517 B | yes (0 non-relocation difference bytes, 135 = 135 instructions) |

One **new window** `node115-re004-notcap-assets-3d19870`; census.py refuses extents that overlap the registry or
shards, and overlaps.py printed nothing after registration. This is a relocation-qualified match, not a
byte-for-byte one: the 28 differing bytes all lie inside the 7 relocation fields (28 B: two GOT calls, three
RIP-relative .rodata loads of the tier table, one Location load, the GOT unwrap_failed call).

Twin scan (checks.py twins): of the 47 545-byte .text FDEs only 0x3d19870 is relocation-qualified against bodies.bin.

The two callees are **not** modelled: GOT 0x421a520 (Address allow-list test, 21-byte compares) and GOT 0x3c43150
(table lookup by u32 id, 32-byte by-value result) have opaque stand-ins in the harness, and nothing beyond this one
FDE is credited.

## Shape (observed from the target disassembly)

`fn(self: &Meta, user: &Option<Address>, asset: u64, n: u64) -> u64`:

1. `mult = 1`; if `user` is Some (tag byte 1) then `mult = 2 * f(&addr) + 1` with f = GOT 0x421a520 (bool);
2. `asset / 10000` must equal `self.dex` (+0x50) and `asset % 10000 < self.universe.len` (+0x10), else
   unwrap_failed with Location l1/src/perp_meta.rs:163:38; universe stride 32 B, u32 table id at +0x18;
3. GOT 0x3c43150(out, self, id) returns 32 B; only the pointer at +0x10 (a hybrid book) is used;
4. first entry of the book: Small = VecDeque<(u64, V 32 B)> front (cap niche i64::MIN marks Large), Large =
   BTreeMap leftmost leaf (edges +0x1c8, len +0x1c2); the u8 at V+0x18 is read;
5. the 48-byte .rodata table at 0x7bbf40 = [(25, 30e12), (20, 5e12), (10, 2e12)] (checks.py rodata) is copied to the
   stack and scanned in order with `lev >= threshold`; no match or an empty book gives 500e9 (0x746a528800);
6. `base.saturating_mul(mult).saturating_mul(n)` (mul/jo to u64::MAX).

## Inferences (not proven by bytes alone)

* Source shape: `first().map(|t| t.max_leverage).and_then(|l| TIERS.into_iter().find(|(x, _)| l as u64 >= *x))
  .map_or(500_000_000_000, |(_, v)| v)`. `into_iter()` on the const array is what keeps the stack copy (an
  array::IntoIter alloca); `map_or` rather than `.map(..).unwrap_or(..)` gives the target's `cmp al,0xa; jae` and
  block order. The `.map(..).unwrap_or(..)` negative control is 545 B but not relocation-qualified (offline.log).
* The values read as USD notional caps in 1e6 fixed point by max leverage (30M / 5M / 2M / 500k), tripled for
  allow-listed users; names (notional_cap, max_leverage, Tier) are inferred. What 0x3c43150's other three result
  words are is **unknown**.

## Reproduce

    python3 RE/census.py --verify
    python3 RE/census.py --verify --rebuild
    python3 RE/compare.py DEPS_DIR
    python3 RE/checks.py twins
    python3 RE/checks.py rodata

(RE = research/work-items/RE-004-node115-perp-notional-cap.) Toolchain: rustc 1.95.0, opt-level=3,
overflow-checks, lto=thin, codegen-units=256 for hl_pn_l1; only external crate tikv-jemallocator =0.6.0 (global
allocator). Harness l1 source is forbid(unsafe_code) clean-room Rust under MIT.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (pn.rs). It now reports the locations node 115 has: l1/src/perp_meta.rs:163:38 (asset lookup unwrap). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 1 complete first-party assets FDE(s) (545 B, raw_equal=517 B / 94.86%)). offline.log holds the build, the audit and the census rebuild.
