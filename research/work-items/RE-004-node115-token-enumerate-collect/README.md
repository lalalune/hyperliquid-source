# RE-004: node 115 token enumerate collect fold 0x2eddfa0 (519 B, relocation-qualified match)

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x2eddfa0..0x2ede1a7 | 519 B | 476 B | yes (0 non-relocation difference bytes, 124 = 124 instructions) |

One **new window** `node115-re004-tokenum-assets-2eddfa0`; census.py refuses extents that overlap the registry or
shards, and tools/byte_window_overlaps.py printed nothing after registration. This is a relocation-qualified match,
not a byte-for-byte one: the 43 differing bytes all lie inside the 11 relocation fields (44 B: GOT malloc, GOT memcpy,
the direct call to 0x2f18430, three Location loads, three GOT overflow panics, GOT handle_error, _Unwind_Resume).

Twin scan (checks.py twins): of the 61 519-byte .text FDEs only 0x2eddfa0 is relocation-qualified against bodies.bin.

The callee 0x2f18430 (634 B, consumes the token record by value) is **not** modelled: the harness has an opaque
stand-in, and nothing beyond this one FDE is credited.

## Shape (observed from the target disassembly)

`<Map<Map<Enumerate<slice::Iter<Token>>, F1>, F2> as Iterator>::fold` driving `Vec<Out>::extend`:

1. Map state `{cur, end, count, &meta, &ctx}` (rdi+0 .. +0x20); accumulator SetLenOnDrop `{&mut len, local_len, buf}`;
   32-byte items, 64-byte outputs (four movups per element);
2. per item: `meta.dex (+0x50) * 10000` (jo) `+ count` (jb), both with Location l1/src/asset/pdi.rs:32:14 (0x6461258);
3. the byte at item+0x1d is loaded first (held in rbx across the clone), then the String at item+0 is cloned
   (malloc len + memcpy, or dangling 1 for len 0; allocation failure goes to handle_error);
4. the owned record is assembled on the stack in the order String (+0x48), byte from +0x1d (+0x65), u32 from +0x18
   (+0x60), byte from +0x1c (+0x64) and passed by pointer with (out, id, &record, ctx) to 0x2f18430;
5. the Enumerate count increment is overflow-checked after the call (core/src/iter/adapters/enumerate.rs:141:17).

## Inferences (not proven by bytes alone)

* Source shape: `tokens.iter().enumerate().map(|(i, t)| (meta.dex * 10000 + i, t)).map(|(a, t)| make(a, Token { .. }, ctx)).collect()`.
  The two chained maps are what make the preheader load `&ctx` (outer map) before `&meta` (inner map); the
  negative control with one fused closure is 519 B with only that load order different (472 raw-equal, 4
  non-relocation difference bytes; offline.log).
* The token struct is declared `{ name: String, X: u8, Y: u32, Z: bool-like }`: aggregate stores follow declaration
  order (X before Y and Z), and rustc's niche-first layout puts a `bool` Z at +0x1c ahead of the u8 X at +0x1d.
  In unlogged exploration a plain u8 Z or other declaration orders did not qualify; no numbers are claimed for
  them here. Z being a bool is inferred from layout only; any single-byte type with a niche would do.
* X at +0x1d matches the wei_decimals byte read by 0x37bf640 (RE-004-node115-token-amount-fold); the names
  wei_decimals / sz_decimals / flag are inferred. The record is built field by field (X first) rather than by a
  derived Clone; the source may be a struct literal of a different (owned) type with the same layout.
* What 0x2f18430 builds and what `ctx` is are **unknown**.

## Reproduce

    python3 RE/census.py --verify
    python3 RE/census.py --verify --rebuild
    python3 RE/compare.py DEPS_DIR
    python3 RE/checks.py twins

(RE = research/work-items/RE-004-node115-token-enumerate-collect.) Toolchain: rustc 1.95.0, opt-level=3,
overflow-checks, lto=thin, codegen-units=256 for hl_te_l1; only external crate tikv-jemallocator =0.6.0 (global
allocator). Harness l1 source is forbid(unsafe_code) clean-room Rust under MIT.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (te.rs). It now reports the locations node 115 has: l1/src/asset/pdi.rs:32:14 (asset id encoding). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 1 complete first-party assets FDE(s) (519 B, raw_equal=476 B / 91.71%)). offline.log holds the build, the audit and the census rebuild.
