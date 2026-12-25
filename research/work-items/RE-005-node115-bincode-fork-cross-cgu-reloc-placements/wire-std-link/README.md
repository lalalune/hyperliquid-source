# RE-005 #3907 · Static panic dispatch from the four-word wire reader

Serialization on Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8f0995c8838808e7c48e2f46137780d53a8dad55. Static analysis only.

## Evidence

Replayed wire-locations and wire-core-link against this base. The latter
matched panic_fmt bytes but left rust_begin_unwind as GLOB_DAT. Using
the installed Rust 1.95 core and std archives replaces that import with
RELATIVE to ELF VA 0x5c826c0. An initial hand-selected archive set missed
allocator glue and gimli. An empty Rust staticlib supplies the compiler's
support objects and dependency closure. No captured code is linked.
Runtime archives retain their upstream licenses.

Both wire errors reach the same stack transfer. In the target
body, 0x1680ea6 calls via target slot 0x64e1f30. The callee copies
16 bytes from rdi, appends the original pointer and passes the resulting
stack address via rdi. Call 0x5c826d7 uses target slot 0x64ec5d8 to
reach 0x5c78380. Its direct call at 0x5c78384 reaches 0x5c812d0.
Slots quoted here are target coordinates. Each build matches all seven
checked RELATIVE destinations, with different slot spacing. The linked
symbol names suggest the short backtrace wrapper and panic handler.

## Comparison and limits

offline.log records linked then target bytes and differing offsets for
14 complete target FDEs, including the original eight readers. No masks.
GOT 0x64e1de0 yields 2418/2445 raw, including exact panic_fmt.
GOT 0x64ec2f8 yields 2415/2445, including exact rust_begin_unwind.
The nine-byte wrapper is exact in both. Differences occur only in
indirect call displacements. Layouts are alternatives. Adjacent slots
fail destination checks. The handler has unequal extents (157 linked,
154 target) and is excluded. Next compare both payload vtables and the
hook calls. Joint layout, cleanup, unwind and ELF identity remain open.
No registration, gate, new dependency source build or runtime claim.

## Reproduce

From repository root with work/ present, Python, Capstone, rustc,
bundled LLD and system DSOs as identified in offline.log. Uses the
wire-locations reader compilation flags and harness unchanged. Each
layout is rebuilt twice. The PIE is a comparison artifact only.

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/wire-std-link
    python3 -B "$d/replay_std.py" >work/std3907
    cmp work/std3907 "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)
