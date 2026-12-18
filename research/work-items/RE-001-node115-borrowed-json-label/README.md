# RE-001 #3929 · Borrowed string in a pretty JSON variant

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
One previously unattributed S3 FDE 0x2837720..0x2837b25. Static only.
The serde_json generic belongs with the vendored-crates entries for
action-wire in RE-002-i3929-p12-vote-action-pretty-json.

## Evidence

The P12 packet recorded this as an open reference-taking variant writer.
Scanning direct calls and jumps in .text and decoding each candidate from
its FDE start gives three incoming tail transfers.

| Caller | Site | Bytes |
| --- | --- | --- |
| 0x28e4b90 | 0x28e4f47 | e9d427f5ff |
| 0x28f20d0 | 0x28f2d77 | e9a449f4ff |
| 0x2915860 | 0x291589a | e9811ef2ff |

RE-001-node115-vote-global-json identifies the middle edge from the
VoteGlobalAction dispatcher. Its separate 730-byte helper was a negative.
Here the variant name and payload go through 0x25bf330 at 0x2837836
and 0x28378a4. The store of 0x203a at 0x283786b separates the two quoted
strings. Only then does the code reload the payload pointer from the stack
at 0x2837879 and read pointer and length at +8 and +16.

The patches add a generic delegating function to the P12 harness. It
calls Serializer::serialize_newtype_variant on a borrow of the label
reference. The compiler inlines the serializer into that function.
The complete compared symbol is the delegation, with no added byte
sequences. The field name, enum name and discriminant used in the probe
are modeling choices. The JSON serializer uses the runtime tag and
payload. Passing value directly instead of &value produces 1001 bytes
and loads the string earlier. The replay builds both cases and requires
this negative result. The exact original Rust type remains unknown.

## Comparison

Two independent compiles give 961/1029 raw bytes and 961/961 outside
17 four-byte RELA fields with addend -4 and zero unplaced bytes. Zero
raw-equal windows. The FDE scan finds only this one equal body at the
same size using this mask. CFI instructions agree after removing header
pointers and trailing zero padding. No LSDA. The replay rejects a short
extent, an opcode flip and every individual redirected field.

* Eleven PLT32 calls to 0x231e050 have the reserve role. The 298-byte
  local helper differs from the 142-byte target. Two PLT32 calls to
  0x25bf330 match format_escaped_str_contents, 512/552 raw and all
  512 bytes outside ten fields. No separate credit for either helper.
* The two memcpy GOTPCREL fields select the GLOB_DAT slot 0x64df508.
  The overflow GOTPCREL selects 0x64df520 with RELATIVE addend 0x1681da0.
  The PC32 panic record at 0x6440c20 points to 0x449ad3. The vendored
  serde_json/src/ser.rs path differs from the build path, while line
  2022 and column 9 agree. No path normalization in the byte comparison.

Nested operands, the reserve mismatch, CIE identity, placement and
original caller types remain open. This comparison is independent of
the build of the caller. No linked closure or acceptance gate change.

## Reproduce

Linux x86-64, Python 3.12, Capstone, pyelftools, GNU patch and
rustc/cargo 1.95.0. Locked RE-010-alt-action-serializers dependencies
offline with RUSTFLAGS="-C save-temps" and 16 dependency codegen units.
The harness uses ThinLTO, eight units and LLVM inline and inlinehint
thresholds of 225. No final probe link or execution. From repository
root, initial capture used --record then --register and make catalogue.

```sh
set -e
p=research/work-items/RE-001-node115-borrowed-json-label
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/borrowed-label.log
diff -u "$p/offline.log" work/borrowed-label.log
objdump -d -Mintel --start-address=0x2837720 --stop-address=0x2837b25 artifacts/node/115/hl-node
```
