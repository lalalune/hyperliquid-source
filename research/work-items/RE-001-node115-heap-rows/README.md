# RE-001 #3929 | Two BinaryHeap layouts in the #115 residual

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline a2c025de98ab6082337614eefe1edb551c087330. The question is which
sysroot operations account for empty-attribution S3 unwind indexes
21748–21750. Foundation allocation, rust-alloc dependency only.

## Evidence

All addresses are original ELF VAs. Each range below is a complete .text
FDE with no LSDA and an equal-length BinaryHeap STT_FUNC. The last column
lists four-byte operand offsets in the unlinked symbol.

| Extent (end exclusive) | Operation | Raw equal | R_X86_64_GOTPCREL |
| --- | --- | ---: | --- |
| 0x24b8bb0..0x24b9097 | pop, 64 B | 1243/1255 | 620, 819, 955 |
| 0x24b90a0..0x24b94c4 | pop, 40 B | 1052/1060 | 522, 889 |
| 0x24b94d0..0x24b96d5 | push, 64 B | 505/517 | 34, 319, 335 |

The .text E8 scan confirms 11 calls by decoding from enclosing FDE starts.
See census.json for the sites, call bytes, symbol names, CFI bytes, source
offsets in bodies.bin and both body hashes per comparison.

* The same frame 0x29a6b90 passes the heap at rsp+0x1d8 to pop at
  0x29a6f18 and push at 0x29a7aa2 and 0x29a7ca4. Pop writes the empty
  128-bit tag 2 at 0x24b8d19. Its caller compares that result with
  0x452990 at 0x29a6f26. Push scales indices by 64 and compares presence,
  a 128-bit unsigned quantity at +16 (0x24b9590), then 20 bytes at +32.
  This is consistent with a max heap over (Option<u128>, [u8; 20]).
* The smaller pop has eight direct calls across 0x2d31530, 0x2d319c0,
  0x2d31e50 and 0x2d324a0. At 0x2d315c5 the caller checks remaining
  length and loads the root's words at +0, +8, +12 and +16 followed by
  20 bytes at +20. The signed first comparison at 0x24b9256, unsigned
  pair, memcmp and u64 tie-break at 0x24b92c5 agree with the minimum
  queue in [the insertion packet](../RE-004-node115-heap-push/).
  Empty pop writes zero at +8 (0x24b91c6), modeled by NonZeroI32.
  Reverse and the derived record ordering reproduce both sift directions.

## Implementation and comparison

probe.rs instantiates the licensed rustc 1.95.0 sysroot methods. The
independent upstream Vec append in grow.rs causes grow_one to be referenced
through the GOT. Omitting that crate and keeping the same row alias gives
a 501-byte push instead of 517. This is a code generation condition.
Original crate boundaries and nominal row types remain unknown.

The object relocation entries all have addend -4 and zero source fields.
The verifier resolves each target displacement from its end. Only push
offset 34 goes to 0x64e5c10, RELATIVE to registered RawVec::grow_one
0x43bcd00, whose 0x43bcd26 immediates specify alignment 16 and size 64.
The seven others reach GLOB_DAT memcmp at 0x64dfb50, including loads
into r15 for indirect calls in both large-row methods. No vtable or other
data relocation occurs in these three bodies. The external libc binding
and the bridge's own grow implementation are outside the comparisons.
The object CIE matches and the FDE range and instructions agree after
ignoring trailing CFA nops. Push has four extra object padding bytes.
FDE references and linked layout remain open.

Two builds give identical selected objects. All 2,800 non-relocation
bytes agree. Zero full raw matches, three relocation-qualified matches,
zero unmatched out of three. No placed operands. Flipping the entry
opcode or shortening each body fails. A changed masked call passes the
byte mask but fails the independent destination check. Same-length
masked twins at 0x4ecb290, 0x4ecae60, 0x4545820 and 0x4ecb780 are
excluded even though their slots agree.

## Reproduce

Run from the repository root with Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The two
compiler commands in census.json run in a temporary directory under
work/ with only the two Rust inputs. No Cargo dependencies or execution
of compiled code. The checker adapts the repository's RE-004 heap-push
ELF checks and uses register_census_delta for the rust-alloc shard.

```sh
p=research/work-items/RE-001-node115-heap-rows
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

For regeneration use `python3 -B "$p/census.py" --generate --register`
and `make catalogue`. The next question is how 0x29a6b90 produces the
optional priority from the account reads. No component or identity gate
is requested.

## Catalogue blocker on bb18b2a301

After the margin iterator integration, make catalogue rejected the
registry digest for RE-007-i3916-risk-tier-by-leverage/records.json.
The old digest c6af461c…a4b2d identifies records-before-integration.json.
The new record differs only in the symbol hash. Replayed both checks
below, including the two builds and controls, then refreshed the shared
index digest via tools.byte_windows_io.replace_windows with no window
changes for that packet. Its evidence files and 895-byte comparison are
unchanged by this work.

```sh
d=research/work-items/RE-007-i3916-risk-tier-by-leverage
sha256sum -c "$d/MANIFEST.sha256"
CARGO_BUILD_JOBS=3 python3 -B "$d/verify.py"
```
