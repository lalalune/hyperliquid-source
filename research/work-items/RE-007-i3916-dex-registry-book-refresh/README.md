# RE-007 node #115: dex-registry two-collect wrapper 0x274f9d0 and its Vec::from_iter 0x3d6f260

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component dex-registry, found by the risk lane (issue 3916). Partial packet: two functions.
Crate: `src/node115-dex-registry-book-refresh`, rustc 1.95.0, ThinLTO, 16 codegen units, dependencies from the repository vendored sources.

## Result

2 complete FDEs, 709 bytes: every byte outside relocation fields is equal (0 non-relocation differences); offline.log lists the relocation fields.
The relocation fields are masked, not linked: the compiled object leaves them unresolved. One data field (the two-entry f64 table) selects the same 16 bytes in #115 as in the build: 1.0, 1.5. This is a partial packet and changes no gate.

| Owner | Windows | Bytes |
|---|---:|---:|
| dex-registry | 1 | 450 |
| dex-registry (dependency rust-alloc) | 1 | 259 |

**Checked for this window.** The FDE extent, every byte outside relocation fields, and the data behind the constant-pool field. The call fields (0x3d6f260, 0x2cfc8c0, 0x2d193f0, _rjem_sdallocx, _Unwind_Resume) are masked, not linked; the functions #115 selects there are listed in offline.log, and none of their bodies is part of this packet.

**Observed in #115.** Arguments: rdi = state, sil = mode, rdx = pointer to a 12-byte value (copied as 8 + 4 bytes), rcx, r8, r9 and one stack word. The body builds an iterator (state, 0, state+0x10, state) and calls Vec::from_iter 0x3d6f260; its fold 0x37bfc90 computes, per index i, the checked key word(state+0x50) * 10000 + i and looks it up in the map at state+0xf0, writing 8-byte elements. It loads 1.0 or 1.5 from a two-entry table by mode == 2. If the word at state+0x378 is i64::MIN (the BTreeMap variant of the L1Map niche) it calls L1Map::from_iter 0x2cfc8c0 with the iterator (state, 0, state+0x10, state+0x4c8, state, &factor); otherwise the map is empty (0, 8, 0, 0). It then passes &mut state+0x148 and a 120-byte struct by value to 0x2d193f0: Vec at 0, map at 0x18, rcx at 0x38, state+0x378 at 0x40, state at 0x48, r8 at 0x50, r9 at 0x58, the stack word at 0x60, the 12-byte value at 0x68 and mode at 0x74. 0x2d193f0 reads the same offsets and returns nothing. The only caller is 0x2bf2ed0 (one call site).

**Inferred.** The owner is dex-registry: 0x2bf2ed0 is dex-registry in the RE-001 owner table and 0x274f9d0 itself is listed there as dex-registry by the callers rule. The 12-byte value is most likely a chrono NaiveDateTime (i32 date, u32 secs, u32 frac); only its size and alignment reach this code. What the two collections hold and what 0x2d193f0 does are not established here.

**Model.** All names, the padding arrays, the value types and the bodies of the callees, closures and `mark` are layout stand-ins; see the module comment in b/src/refresh.rs. Fitted to #115: the field offsets; the first closure pair captures the whole Dex (a method call, not a field path); the second closure captures the 0x4c8 map through a local bound after the range, so it comes before the Dex in the closure; the first scalar argument is a reference (that places it before the other references in the argument struct); the argument struct declares mode and time early, which gives the #115 store order; Book::update is crate-private; and the model is compiled in the binary crate. In a position-independent rlib the from_iter call goes through the GOT, while #115 calls it directly.

**Build devices.** codegen-units is 16 in Cargo.toml. Trials outside this packet log: in this crate location 8, 12, 16, 24 and 32 units gave the same body and 4 units did not; an earlier rlib layout gave a GOT call. Those trials are not logged here, so they are not counted as evidence.

**Second window.** 0x3d6f260 (259 B) is alloc SpecFromIterNested::from_iter for Vec<u64> over the first iterator: it allocates n * 8 bytes and calls the fold 0x37bfc90. It is tagged dependency rust-alloc (upstream code instantiated with first-party closures). Its direct call sites are 0x274fa26, 0x3d6f1cc, 0x5aeb936 and 0x5aebb16 (functions 0x274f9d0, 0x3d6eee0, 0x5aeb8e0, 0x5aebac0). It matched once the price closure was modelled as book.get(&id).copied().unwrap_or(0), the shape that RE-004-node115-book-amount-extend recovered for the fold; with .unwrap() it was 341 bytes because the fold was inlined (trial not logged).

**Not in this packet.** The callees 0x37bfc90 (registered by RE-004-node115-book-amount-extend; this build does not reproduce it, 551 against 518 bytes, trial not logged), 0x2cfc8c0 (already registered by RE-001-node115-base-l1map-from-iter) and 0x2d193f0, and the caller.

## Reproduce

    python3 research/work-items/RE-007-i3916-dex-registry-book-refresh/verify.py            # committed bodies against the target
    python3 research/work-items/RE-007-i3916-dex-registry-book-refresh/verify.py --rebuild  # compile again, require identical bodies
    python3 -m unittest tests.test_dex_registry_book_refresh_115

## Windows

| Extent | Bytes | Owner | Function |
|---|---:|---|---|
| `0x274f9d0..0x274fb92` | 450 | dex-registry | two collects (Vec via 0x3d6f260, L1Map via 0x2cfc8c0 when the +0x378 map is a BTreeMap), factor 1.0 or 1.5 by mode 2, then 0x2d193f0 with a 120-byte argument struct |
| `0x3d6f260..0x3d6f363` | 259 | dex-registry, rust-alloc | Vec<u64>::from_iter over (0..n).map(asset id).map(book lookup or 0), calls the fold 0x37bfc90 |

verify.py is the RE-007-i3916-info-margin-table-view checker with one change: a size-0 label in a mergeable constant section (SHF_MERGE, not strings) is compared over one section entry, not to the end of the section.
