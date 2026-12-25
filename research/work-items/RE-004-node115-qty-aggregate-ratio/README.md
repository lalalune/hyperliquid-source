# RE-004: node 115 quantity aggregate twins 0x22f0280 / 0x5afb3b0 (490 B each, relocation-qualified match)

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x22f0280..0x22f046a | 490 B | 462 B | yes |
| 0x5afb3b0..0x5afb59a | 490 B | 469 B | yes |

**Retired (rule h):** the 0x5afb3b0 window left the registry in RE-004-node115-rule-h-retire. Its panic
Location table at 0x64bc890 names l1/src/bridge2.rs where 0x22f0280 names l1/src/clearinghouse/oracle/oracle.rs,
so the shared source does not build that body. Only 0x22f0280 stays credited.

Two **new windows** (`node115-re004-qtyagg-assets-22f0280`, `node115-re004-qtyagg-assets-5afb3b0`), 980 B in total,
both reproduced by one compiled body (`bodies.bin`, 490 B). Neither extent was in the registry or shards before
(census.py refuses overlaps) and `overlaps.py` printed nothing after registration. A relocation-masked scan of all
49 FDEs of 490 bytes found exactly these two.

## Shape (observed from the target disassembly)

`fn(out: *mut [u64; 4], items: *const Item, len: usize)` with 0x288-byte items:

1. `len == 0` writes 0 (None) before the prologue;
2. loads the triple `(key, a, b)` at item offset 0x258 of `items[0]`; for `len == 1` it goes straight to the final test;
3. otherwise a bottom-tested loop over `items[1..]` (indexed byte offset, end = (len - 1) * 0x288) adds `a` and `b`
   with two unsigned checked adds; each overflow calls the quantity-alert hook through the GOT (0x64e4ea8, edi = 0,
   Location l1/src/qtys/mod.rs:831:1 for `a`, :833:1 for `b`) and saturates; only **after** both adds is the item key
   compared with the first key, and a mismatch writes None;
4. final test: None when `a > b` or `a - 1 >= b` (wrapping, i.e. `a == 0`); else `per = b / a` (32-bit divide fast
   path) and the output is `[per, a, b, key]`, where `per` doubles as the Option niche (never 0 since `a <= b`).

The twins differ only in their relocation targets (each copy points at its own pair of identical Location records,
0x642d228/0x642d3e0 and 0x64bc7e8/0x64bc890).

## Inferences (not proven by bytes alone)

* Source shape: `items.split_first()?`, then `rest.iter().position(|it| { q.a = q.a + it.a; q.b = q.b + it.b;
  it.key != q.key }).is_some()` returning None, then **one** condition `a > b || a.wrapping_sub(1) >= b` and
  `NonZeroU64::new(b / a)?`. The exact spelling is not determined; the two negative controls in offline.log show what
  the bytes do pin down: a plain `for` loop with early return gives a 463-byte top-tested loop (LoopRotate skips a
  loop whose latch is the key-check exit), and splitting the final condition into two `if`s gives 44 differing
  non-relocation bytes (the None epilogue is duplicated instead of shared). `wrapping_sub(1) >= b` is one source
  spelling of the observed `lea rdx,[a-1]; cmp rdx,b; jae`; a range test such as `(1..=b).contains(&a)` is folded
  by LLVM into `test a,a` in this context, so the original may use a different but equivalent formulation.
* `a` and `b` are two distinct unsigned quantity types with their own `Add` impls (two distinct Locations, lines 831
  and 833 of the quantity macro file); which quantities they are and what the key is are **unknown**. `per = b / a`
  is called a ratio here by inference only.
* `hl_qa_qtys::quantity_alert` is a first-party stand-in for the external alert hook; only its call ABI
  `(u32, &Location)` through the GOT is observed. `Item` uses `#[repr(C)]` only to pin the triple at +0x258.

## Reproduce

    python3 research/work-items/RE-004-node115-qty-aggregate-ratio/census.py --verify
    python3 research/work-items/RE-004-node115-qty-aggregate-ratio/census.py --verify --rebuild
    python3 research/work-items/RE-004-node115-qty-aggregate-ratio/compare.py DEPS_DIR

Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin, codegen-units=256 for hl_qa_l1; only external crate
tikv-jemallocator =0.6.0 (global allocator, kept from the RE-004 harness template). Harness source is
`forbid(unsafe_code)` clean-room Rust under MIT.

## Commit title correction (audit 2026-12-17)

The landing commit fb1df22493 says "byte-for-byte". The evidence (table above, offline.log) is a
relocation-qualified match: 462/490 (0x22f0280) and 469/490 (0x5afb3b0) bytes raw-equal, every differing byte inside a relocation field.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (qa.rs). It now reports the locations node 115 has: l1/src/qtys/mod.rs:831:1 (overflowing addition of the first quantity; the audit does not reach the second quantity, whose line 832 is a placeholder; a single macro invocation for both types lets LLVM merge the two alert paths and the census rebuild then fails, so #115 has two distinct location constants). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 2 historical assets FDE comparisons (980 B, raw_equal=931 B / 95.00%)). offline.log holds the build, the audit and the census rebuild.

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location that #115 loads in the window. The second quantity is at l1/src/qtys/mod.rs:833:1 (0x22f0280 and its copy 0x5afb3b0 load the same two locations, 831:1 and 833:1, and no bridge2.rs path), so the harness invocation moved from the placeholder line 832 to 833. Census rebuild unchanged (offline.log).
