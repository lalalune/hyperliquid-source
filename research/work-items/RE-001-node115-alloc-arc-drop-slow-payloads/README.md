# RE-001 · node 115 · Arc<T>::drop_slow for seven payload layouts (foundation, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- Seven unregistered .text FDEs are rustc 1.95.0 `Arc<T>::drop_slow` bodies: drop the payload, then the implicit
  Weak (dangling check against usize::MAX, `lock dec` of the weak count, `sdallocx(inner, size, 0)` as a tail jump),
  with a cleanup pad that still releases the Weak when the payload drop unwinds. Each is reached only through one
  GOT slot (0x5a8c320 via 0x64e7238, 20 call sites; 0x5a8e530 via 0x64ebc10, 2; 0x5a8e750 via 0x64e72d8, 6;
  0x5a8ea90 via 0x64e7228, 27; 0x5a8f070 via 0x64e7410, 9; 0x5a8eef0 via 0x64e7220, 87; 0x5a8eb50 via 0x64e7218, 16;
  offline.log, xref scan).
- Payload shape read from the node code (ArcInner size from the free, field offsets from the drops):

  | FDE | bytes | ArcInner | payload as read from the code |
  | --- | ---: | ---: | --- |
  | 0x5a8e750 | 100 | 0x218 | 8-byte lock word, then one out-of-line drop of the 0x200-byte data (0x5a59fb0) |
  | 0x5a8e530 | 126 | 0x40 | Option of a byte buffer (niche i64::MIN, align-1 free), then a 0x18-byte field dropped by 0x524ea80 |
  | 0x5a8ea90 | 182 | 0x78 | type with Drop::drop (0x565bfc0); fields Option<Arc<_>> at +0x60 (drop_slow via GOT), then a 0x60-byte part (0x5a48ab0) |
  | 0x5a8c320 | 178 | 0x38 | 8-byte lock word, then a ring/tree map: tree tag i64::MIN -> 0x524c6b0, ring -> 0x585fa30 then free cap * 0xb0 |
  | 0x5a8f070 | 306 | 0x28 | type with Drop::drop (0x565c0c0); fields Option<Arc<_>> at +0x10 (drop_slow via GOT), Option<Box<dyn _>> at +0 |
  | 0x5a8eef0 | 381 | 0x80 | 8-byte lock word, 0x30 bytes, ring/tree map of 0x18-byte rows (slice drop 0x57d76b0, tree IntoIter drop 0x5250480), 0x18 bytes |
  | 0x5a8eb50 | 272 | 0x38 | 8-byte lock word, ring/tree map of 0xf8-byte rows (ring Drop 0x585c100, tree drop inlined down to IntoIter::drop 0x5255cd0) |

- src/main.rs (+ path crate adl) reproduces all five with stand-ins: Mutex<X200>, (Option<String>, Y18),
  E78(Option<Arc<adl::Inner>>, Z60), Mutex<L1Map<u64, (L1Map<u64,u64> x3, [u64; 9])>> (the row type with which
  RE-001-node115-upper-l1map-row-drops reproduced the callee 0x524c6b0) and F28(Option<Arc<adl::Inner>>,
  Option<Box<dyn Any>>), plus two layouts taken from other packets' reproduced callees: the client block cache
  rows (u64, Client(Arc, Arc)) of RE-012-node115-client-cache-map inside a repr(C) ([u64; 6], map, [u64; 3]) for
  0x5a8eef0, and the CASE006 row (9-variant key, repr(C) Row(Vec<u8>, Pair<19>)) of
  RE-001-node115-foundation-map-wide for 0x5a8eb50. A few never-inlined extra users of those row types (truncate,
  into_iter) keep the slice, ring and tree-iterator drops out of line; they are a build device, not a node claim.
  build.py --build (cargo, rustc 1.95.0, thin LTO, overflow checks, codegen-units 16,
  tikv-jemallocator 0.6.0) gives bodies of 100, 126, 178, 182, 272, 306 and 381 bytes. build.py --register scans every
  complete .text FDE of those lengths: exactly the seven compare relocation-qualified (no further copies).
  0x5a8e750 (100 bytes, X200) was registered on main first by node115-arc-release-pair-5a8e750
  (RE-001-i3906-arc-release-pair), so it is kept here as an already-registered control, not credited:
  6 new windows, 1,445 bytes, 1,287 raw-equal.
- Build facts found while fitting (scratch probes, not committed, so not part of the evidence): the inner Arc's
  drop_slow is a 6-byte GOT call only when its payload type lives in another crate that instantiates that
  drop_slow itself (adl::hold); with a local type it is a 5-byte direct call (180 bytes instead of 182). With a
  plain Box<dyn> instead of Option<Box<dyn>> F28 is 301 bytes (no null test). With (String, [u64; 21]) rows the
  ring and tree drops inline into the drop_slow (574 bytes); rows that own nested maps keep them out of line.
  For 0x5a8eef0 without repr(C) rustc moves the map to the front (same length, 11 bytes differ); for 0x5a8eb50 a
  non-repr(C) tuple row (Vec<u8>, map, map, [u64; 19]) keeps BTreeMap::drop out of line (178 bytes).
- Negative control (offline.log): the same source at codegen-units 2 and 3 reproduces none of the seven (all
  relocation-qualified checks false; most bodies change length, the C70, Nine and, at 3 units, L1Map bodies keep
  their length but differ).
- Relocation destinations (windows.json): sdallocx, _Unwind_Resume and panic_in_cleanup are the same in all seven.
  Both GOT slots of the inner Arc resolve to 0x5bc24b0 (registered as node115-rayon-5bc24b0). The payload drops
  0x524c6b0, 0x585fa30 (ring/tree row drops), 0x524ea80 (registered as a BTreeMap Drop::drop, so the 0x18-byte
  field of the 0x40 payload is likely a BTreeMap) and 0x5a3eac0 have registered windows; 0x5a59fb0, 0x565bfc0,
  0x5a48ab0 and 0x565c0c0 have none. The callees of 0x5a8eef0 (0x57d76b0, 0x5250480) and of 0x5a8eb50 (0x585c100,
  0x5255cd0) are the registered windows of the two packets whose row layouts are reused, and the probe compiles
  its own tree IntoIter::drop and ring Drop for the 0xf8 rows at the same lengths (148 and 328 bytes).

## Inference and limits

- Credit is layout-equivalent: the payload types are stand-ins of the right sizes, field offsets and drop shape.
  The 8-byte lock word is read as std Mutex (futex + poison flag) by size and position only; the node types are
  not identified.
- Owner not established: the drop_slow bodies are generic rust-alloc code reached through GOT slots from
  unregistered callers; registered as dependency rust-alloc under foundation, not as first-party credit. Labels
  of registered callee windows come from other packets and are not re-checked here.
- Not reproduced and left open: the first-party payloads 0x5a8c180 (402 B, ArcInner 0x748), 0x5a8c870 (258 B,
  0x358), 0x5a8e5b0 (416 B) and 0x5a8ec60 (430 B).
- The 0x5a8eef0 payload is read as the client block cache (Arc<Mutex<Cache>> of RE-012-node115-client-cache-map)
  only because its rows and callees are that packet's; that packet's Cache stand-in is 0x18 bytes shorter.
- build.py imports Image and obj_functions from RE-001-node115-foundation-vecdeque-insert-variants/build.py.

Files: Cargo.toml, Cargo.lock, rust-toolchain.toml, src/main.rs, adl/, build.py, bodies.bin + bodies.json,
windows.json, offline.log, MANIFEST.sha256. Registry shard: research/byte-windows/rust-alloc-arc-drop-slow-payloads.json
(ids node115-arcdropslow-*). Test: tests/test_alloc_arc_drop_slow_payloads_115.py.
