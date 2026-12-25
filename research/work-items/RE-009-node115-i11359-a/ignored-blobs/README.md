# RE-009 #11359 · ABCI restart ignored strings and binary values

Storage / serialization. Linux x86-64 artifacts/node/115/hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 71ad1f049c3d1ce1a3e41a968941b1085aece4a1. All addresses ELF VAs.

## Evidence

The extension packet left the string call unresolved. From the restart
map at 0x1b451e7, 0x19ccaf0 handles fresh fixstr directly with low five
bits. The table at 0x5064dc sends c4..c6 and d9..db to separate length
paths. A short big-endian count exhausts the reader. A complete count
with a short payload returns 1 without committing any payload bytes
(0x19ccfa7 and 0x19cd003). Success commits the entire slice. Neither
path spends depth. Binary returns 9 directly at 0x19ccfc9.

For strings, the call at 0x19cd038 resolves via R_X86_64_RELATIVE
0x64dfca8 to 0x16815e0. Its stack result is ignored. The unconditional
9 at 0x19cd041 explains why malformed UTF-8 can pass here. This says
nothing about validating known fields or keys. offline.log records
selected caller bytes, full helper bytes, FDE hashes and the table.

## Reproduce

Linux x86-64 from repo root after make fde-index with Python 3.12.3,
Capstone 5.0.7, GNU binutils 2.42, rustc and Cargo 1.95.0. run.sh uses
the sibling ignored-scalars lock offline and records build options.
Only locally built Rust runs.

~~~sh
p=research/work-items/RE-009-node115-i11359-a/ignored-blobs
for suffix in '' -second; do
  bash "$p/run.sh" "$suffix" >work/i11359-blobs"$suffix".log
  cmp "$p/offline.log" work/i11359-blobs"$suffix".log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Two builds agree. Local rmp-serde 1.3.0 any_inner at 0x1a1c0 calls
through 0x68860 to core::str::converts::from_utf8 at 0x5edb0 and
likewise writes 9 unconditionally. The 503-byte helper matches 499
raw bytes. Only the LEA disp32 at offsets 46..49 differs. Both
destinations (target 0x46ebe7, local 0xd24d) match 256/256 bytes.
A changed opcode and a shifted table fail comparison. The catalogue
already covers these ranges as node115-std-16815e0 (from_utf8_mut)
and node115-rust-literal-46ebe7. Machine code does not distinguish
source mutability. The new evidence connects both callers. Their
full extents differ (1553 target versus 1610 local).

## Results and limitations

9510/9510 cases agree on tag and cursor between the branch projection
in blobs.rs and IgnoredAny. Every remaining positive fixint is read
back and EOF checked. Samples give hex, tag, consumed and remaining
counts. Full cases.log in each build directory and input are hashed.
Coverage includes all single bytes, surrogate and overlong sequences,
maximum counts, short headers and payloads under 0, 29 and 30 arrays.
Initial checkout make verify failed on a digest mismatch for
src/exchange/src/perp_trade_limits.rs and catalogue-check on unpinned
comparison evidence at tools/byte_progress.py:390. No registration
or gate requested. No captured execution or recorded-root validation.
Next trace cached markers and unknown-field continuation into a known
restart key. Checkpoint replay and certificate checks remain open.
