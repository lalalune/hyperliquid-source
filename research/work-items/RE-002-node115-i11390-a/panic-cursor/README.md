# RE-002 #11390 · Panic line buffer and retry

Foundation, rust-std on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 925dbd3b8c050f15329d78ee4eac7e726cae2040. ELF virtual addresses.

## Evidence

Change types: non-ui

Test results: make doctor reported analysis ready and make verify passed.
Two offline comparisons agreed. Run from the repository root with Python
3.12.3, pyelftools 0.33, ar 2.42 and rustc 1.95.0 (59807616e).

    d=research/work-items/RE-002-node115-i11390-a/panic-cursor
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log records the two callers, literals, compiler and
target bodies, GOT RELATIVE destinations, placement operands and FDE.
The prior panic-writer-tables log is replayed and checked in full.

Proof of change: The two calls at 0x5c811c0 and 0x5c811e3 converge
on [0x5c80370,0x5c8061c). The previously qualified ThinLTO census
body now compares 591/684 raw and 684/684 placed. The nested Location
Display at [0x5ca7310,0x5ca7372) compares 87/98 raw and 98/98 placed
from published libstd section 1943. Its 32-byte FDE matches after
placement at 0xfe2dac. Review metadata overlap only. Both code windows
are registered already.

## Implementation and comparison

Reuses the MIT OR Apache-2.0 rustc sysroot and the rust-tls-runtime-census
rt_tokio_tls_net ThinLTO object (opt-level 3, overflow checks on, save-temps).
No rebuild or target execution. The 698-byte non-LTO section 449 supplies
literal and symbol evidence only. The replay uses the census relocation
order, checks all four-byte fields and computes S+A-P including gettid's
-5 addend. GOTTPOFF at +61 becomes a MOV immediate preserving RDX.
The -1056 thread offset and repeated .bss address 0x64fffe8 are observed
layout inputs. Their identification as thread ID and main thread storage
is inferred from section 449. No masks. Every placed code byte is flipped
individually. Wrong Cursor tables and shifted line destinations fail.

The zeroed 512-byte stack buffer feeds Cursor table 0x64c2de8 at
0x5c804cd and core::fmt::write at 0x5c804e6. On success the branch at
0x5c805a7 rejects lengths >=513 using panicking.rs:278:46. Otherwise
0x5c805b8 calls write_all (+56). A formatting failure with a stored
error drops it at 0x5c8050f and retries the same 39-byte template
0x434fac via write_fmt (+72) at 0x5c8055f. Without that error the
failure goes to panic_fmt. The two destinations for each method are
in WRITER records. The numeric Display slots reach linked u32 and u64
bodies. GOT slots can alias the same code.

## Results and limitations

The 19-byte str callback at 0x5ca7380 fails section 1945 even after
placement. Different register assignments precede a tail to 0x167fa70.
Exclude it from totals. No unique symbol, TLS allocation, external
runtime, whole-program identity or gate claim. Next check the caller's
backtrace switch and cleanup edges.
