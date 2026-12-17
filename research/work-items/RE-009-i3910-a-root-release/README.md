# RE-009 #3910 · Lower storage root and optional child cleanup

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `42a0081a4573d2d320bd493baf903daecf3cabcb`. All target locations are
linked ELF virtual addresses. This follows two gaps from the
[lower census](../RE-009-i3910-a-snapshot-vectors/README.md).

## Evidence

At 0x269aab5 and 0x269ab58 the registered storage root builder calls
0x26b16d0. Its first-word negation branches on signed overflow. Only the
minimum signed value reaches the boxed writer. Other values select the
24-byte child loop. In contrast, the recursive callee at 0x23128d0
explicitly skips a third case, minimum plus one, before testing for the
box. Calls at 0x26b173d and 0x26b17cc enter that same child cleanup on the
normal and unwind paths. Calls at 0x231295d and 0x23129dc are recursive.

This supports a present root containing optional slots. The
[previous optional-slot study](../RE-009-node115-abci-root-node-drop/README.md)
used a layout stand-in for a different pair. Here the Rust probe uses
the actual incremental hash implementation and a standard buffered writer.
The two pointer targets were independently compiled for this pair.
`src/node115-db/src/snapshot_root.rs` models the tree before reduction.
Its test exercises missing and nested slots and observes the order of
writes when dropping a real buffered writer.

The writer calls through 0x64df510 → 0x160b3a0. This is the registered
BLAKE3 update routine. Reads of +0x68/+0x69 (0x160b3bc..0x160b3c7),
+0x6a (0x160b40e), +0x60 and +0x6b (0x160b466..0x160b46f) identify
the chunk length fields, flags, counter and platform byte. The key is
read at +0x70 (0x160b5aa). The dword at +0x90 is compared to 55 at
0x160b557..0x160b562 before indexing +0x94 with a 32-byte stride.
The wrapper's +0x20 writer offset explains clearing the nonzero count
at +0xb0 before freeing 0x798 bytes. This updates the shared
`src/node115-abci-blake3` leaf layout from 54 entries and an 8-bit
count to 55 entries and a 32-bit count. The implementation uses portable
compression. The platform byte is zero. No SIMD or hash update identity
claim follows from the cleanup comparisons.

## Comparison

| Native FDE | Compiled | Equal raw | Equal outside fields |
| --- | ---: | ---: | ---: |
| 0x26b16d0..0x26b17fc | 300 | 265 | 264/264 |
| 0x23128d0..0x2312a0c | 316 | 288 | 280/280 |

Both rust-core windows are relocation-qualified, neither raw-equal.
Every four-byte field comes from .rela.text in the linked probe. The nine
fields per body bind one buffered writer drop, two optional child drops,
four calls/jumps via 0x64df4a0 to _rjem_sdallocx, one _Unwind_Resume
PLT call and one panic_in_cleanup via 0x64df4c0. There are no direct
literal references in these bodies. FDE instruction streams (excluding
terminal zero padding) and LSDA bytes through the type table base agree.

The 0x23378b0 writer helper has **348 target bytes versus 350 compiled**.
No helper window is registered. Both paths use the same writer operation,
two memmoves, the WriteZero message with kind 23, std::io::Error cleanup,
the same three slice failure locations and calls, BufGuard cleanup and
unwind helpers. [records.json](records.json) binds all 14 references on
each side. The error cleanup uses a tail jump in the build and an ordinary
call with a stack address in the target. Block order also differs. The
helper is identified by its references and usage, with no byte identity
assumed for it or its callees. No other copies are claimed.

## Reproduce

From repository root, using Python 3.12.3, the repository vendored
dependencies and rustc 1.95.0, run

```sh
export CARGO_HOME="$PWD/work/storage-a/empty" CARGO_TARGET_DIR="$PWD/work/storage-a/build"
p=research/work-items/RE-009-i3910-a-root-release
python3 "$p/verify_root.py"
python3 -B -m unittest discover -s tests -p 'test_storage_a_*115.py' -v
for c in src/node115-db src/node115-abci-blake3 "$p"; do
  cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" -j4 -- --test-threads=1
done
python3 tools/byte_window_overlaps.py
```

The edition 2021 probe links with --emit-relocs, ThinLTO, opt-level 3,
16 codegen units, checked overflow and tikv-jemallocator 0.6.0. The
[log](offline.log) covers the rebuild, offline tests and one-bit
corruption of all 616 body positions including the unwind path. Neither
captured executable ran. The checkpoint scan, point task and 59-slot
descriptor builder remain open in the base census. Next resolve the
descriptor-to-visitor bindings at 0x2b7f5b0. No gate change.
