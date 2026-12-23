# RE-001 #3929 — Which key formatter occupies the L1Map vtable slot at 0x64a1728?

- Orderbook reference, dependency rust-core. Linux x86-64 node #115
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source reference `031fdd4313`. Static comparison of the previously
  unattributed S3 .text FDE [0x53d4e60,0x53d4eaa). All addresses are VAs.
  The formatter and reference depth are inferred from this call site
  and the compiler match. The original source declarations are unknown.

## Reproduce

From the repository root on Linux x86-64 use rustc 1.95.0 (59807616e,
LLVM 22.1.2), GNU readelf 2.42, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-001-node115-user-reference-debug
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py" --check >work/user-ref-debug.log
diff -u "$p/offline.log" work/user-ref-debug.log
python3 tools/byte_window_overlaps.py
```

Capture used the same checker with `--record`, then `--register` to
upsert the rust-core reference formatting shard. The checker compiles
addr.rs as an rlib and user.rs twice as objects under work/ with
edition 2024 and opt-level 2. Only the standard library is needed.
The objects must be byte-identical. No target or probe is executed.

## Evidence and inference

RE-001-node115-l1-ownership identified the orderbook reference. In the
L1Map formatter at 0x4e04910 (RE-001-node115-l1map-debug), 0x4e04a01
loads 0x64a1710 into rbx. At 0x4e04a9f this becomes rdx for the call at
0x4e04aa8. The companion vtable at
0x64a1730 travels through r14 to r8 at 0x4e04a08 and 0x4e04aa5.
Its +24 relocation targets the registered orderbook formatter for
&&UserCloidTracker (0x4d99fa0, RE-006-i3915-orderbook-relocations-wave1).
This anchors the orderbook use of the key adapter.

The 32-byte key vtable has no destructor, size and alignment 8,
and an R_X86_64_RELATIVE relocation at +24 to 0x53d4e60. The Rust trait
object for &&User yields the same four stored words, with R_X86_64_64
at +24 naming the compiled reference Debug function. We compare that
function alone. The source exposes the trait object to retain this symbol.

At 0x53d4e64 and 0x53d4e67 the function loads through two references.
It copies 16+4 bytes to the stack and constructs a formatting argument.
The compiler and target both use the ten bytes
`05 55 73 65 72 28 c0 01 29 00` for `User({})` at 0x438f6b.
The pointer at 0x64e0ae0 resolves to the 20-byte Display adapter at
0x150d0c0 (RE-008-node115-consensus-referenced-helpers). The call through
0x64df6f0 resolves to core::fmt::write at 0x1680500. The checker verifies
both dynamic relocations and the registered hashes of caller and helpers.

## Comparison and limits

The independent Rust probe formats a copy of the inner address. Borrowing
the field directly omitted the stack copy. At opt-level 3 the reference
implementation loaded the Formatter fields earlier and the first GOT
operand moved from +37 to +44. Both alternatives failed.

`objects.bin` holds the unchanged 74-byte compiler symbol. `records.json`
retains the symbol, hashes, sites and relocations. Raw equality is 62/74
and fixed equality is 62/62. Resolve only the two GOTPCREL displacements
at +37 and +65 and the PC32 template displacement at +56 using the
recorded destinations and addend -4. The result matches 74/74 bytes.
All 74 one-byte corruptions, one truncation and one extension fail.
The three readelf frame rows agree after normalizing PCs to offsets and
whitespace. There is no LSDA.

No second credit for the caller, neighboring adapters, Display, LowerHex
or fmt::write. This leaves their internals and whole-ELF linkage outside
scope. No gate requested. It remains open whether other map types share this
reference adapter through different call sites.
