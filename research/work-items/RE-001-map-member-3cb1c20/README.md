# RE-001 #3906 · Does 0x3cb1c20 test membership in both map representations?

Foundation, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 092280470f. Independent Rust probe using the standard library.
The model follows the two representations in src/node115-base/src/l1_map.rs.
Static inspection and Rust tests only. No gate requested.

## Evidence

At ELF VA 0x38c023e a direct call to 0x3cb1c20 is followed by a test of AL.
The callee checks the leading word against the signed minimum via overflow of
zero minus the word. At +0xbd the deque path passes the key to 0x4553090
and returns whether its result tag is zero. The other path at +0x1c returns
false for a null root. From +0x34 it searches keys at node+0x7f0 in steps
of 20 bytes using memcmp. The node length is at +0x8ce. Equality returns
true, a miss descends via +0x8d0 with height decremented or returns false
at a leaf. The deque search computes a split and uses stride 0xd0.

The model uses [u8; 20] keys, sorted deque rows and BTreeMap nodes with
[u64; 23] values. This identifies a compatible 184-byte payload layout.
The actual types and caller's domain are unknown. Exporting a second user
of the deque search preserves its insertion index. A single boolean use
gave a matching caller but only 421 helper bytes against 477.

## Implementation and comparison

Two builds of probe.rs against the pinned compiler give the same bytes
and records. census.json and bodies.bin preserve complete rustc STT_FUNC
bodies and SHA-256 values for both ELF FDEs. Only the first is registered.

| Range | Raw equal | Outside relocation fields | Role |
| --- | ---: | ---: | --- |
| [0x3cb1c20, 0x3cb1d02) | 219/226 | 218/218 | membership |
| [0x4553090, 0x455326d) | 457/477 | 457/457 | uncredited deque search |

Each mask is four bytes. At offsets 48 and 193 the caller has respectively
a GOTPCREL load of the memcmp slot 0x64dfb50 and a PLT32 call to 0x4553090.
All five helper references resolve to the same memcmp GLOB_DAT slot.
The frame check omits the CIE delta and initial PC. FDE length, range,
augmentation and CFI agree, with no LSDA. One-byte extent changes, flips
of each unmasked byte and shifted destinations fail. A 176-byte value
keeps both lengths but changes three tree offsets and six deque strides.
The test exercises empty maps, a wrapped ring, hits, misses and a key
differing only in its final byte. It tests the independent model.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3
and pyelftools 0.33, using two new directories:

```sh
p=research/work-items/RE-001-map-member-3cb1c20
bash "$p/build.sh" i10t
bash "$p/build.sh" i10u
python3 -B "$p/census.py" work/i10t work/i10u
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3cb1c20 --stop-address=0x3cb1d02 artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep 064dfb50
```

Use --write to regenerate records. register.py routes the one new window
to fp-foundation. No vtable or other data reference appears in either
probe body. Dynamic memcmp implementation, absolute placement, CIE and
caller identity remain open. Next trace the input map at 0x38c023e to
test the inferred value layout against construction.
