# RE-005 #3912 · MessagePack Action slice and byte inputs

Action-wire, Linux x86-64 artifacts/node/115/hl-node, node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 6cd3e447ba. Which deserializers enter these two dispatchers,
and can the byte case be distinguished from the buffered Action reader?

## Evidence

ELF VAs, exclusive ends. Both readers have 92 dispatch slots. These
are two separate compiled Rust instantiations and two complete FDEs.

| FDE and code | Direct caller sites | Table | Raw | Outside relocations |
|---|---|---|---:|---:|
| 0xe02354, 0x36b6980..0x36b8c84 | 0x31ed605 and 0x31ee1c6 in 0x31ed0f0, 0x38d9829 in 0x38d96c0 | 0x79a23c | 7937/8964 | 7844/7844 |
| 0xe02404, 0x36bd1f0..0x36bf4ef | 0x2f988e3 in 0x2f98810 | 0x79a68c | 7936/8959 | 7839/7839 |

The first call distinguishes the inputs. At 0x36b69d8 the slice reader
calls 0x32a6050, the marker reader documented in
RE-010-action-msgpack-struct-any-115. The compiled any_inner is 2263
bytes vs 2264 in #115. At +169 it calls any_num directly. Node uses a
six-byte call via 0x64e4198 to 0x3475c70. This build's any_num also
differs in extent. Both helpers already have separate dependency entries
in RE-002-node115-deps-wave-content. Neither is counted here.

At 0x2f988da the caller loads a byte into esi with zero extension. At
0x36bd243 the byte reader calls 0x3b6a760. Its movzx eax,sil at +8
and unsigned unexpected-value tag at +17 explain the invalid-type error.
Serde's TaggedContentVisitor handles sequences and maps, leaving the
default visit_u8 to visit_u64 rejection path. input.rs isolates that
specific visitor case with the observed argument order. This is a
bounded reconstruction of the unsigned element fallback. Attribution
to a MessagePack byte sequence is inferred from the caller and the
rmp-serde error type. No input was executed.

The 120-byte helper matches outside five relocation fields. Its 32-byte
Expected vtable at 0x6472b48 has size 32 and alignment 8 for the visitor.
Its relocated method at 0x3b5f020 matches all 24 bytes. The two display
functions via 0x64dfed0 and 0x452a050 and custom at 0x3046740 also
match outside relocations. The checker verifies the format string at
0x44f07a. The registered same-size candidate for 0x3b6a760 in another
packet is untouched. These helper comparisons earn no new windows.

## Implementation and comparison

build.sh reuses the locked dependencies and the outlined SpotDeploy
and UserOutcome derives from RE-005-i3912-action-decode-outlined.
input.rs instantiates Action with a slice and an unsigned byte. A third
instance using ContentDeserializer is emitted in the same build. It has
the same unlinked bytes as the byte case, but a different Rust symbol
and an incompatible first call to a 5601-byte body. That call is seen
in the previous 0x36baef0 at operand +84. The checker selects the byte
instance by the ActionByte relocation, and tests the different callee
against that control. Only the new addresses are registered.

Each body masks exactly 280 four-byte fields with addend -4. The 179
PC32 references include all table entries and literals. Eight GOTPCREL
calls use the memcpy slot 0x64df508. Of 93 PLT32 calls per body, 64 and
65 respectively have matching extents and fixed bytes with no detected
literal or table conflict. The other 29 and 28 differ in size, including
both enum wrappers at indices 27 and 79. comparison.json records every
call site and both hashes. CFI agrees with no LSDA for the dispatchers.
Swapped table entries, shortened bodies and fixed-byte mutations fail
the comparison. Repeated sites do not count as separate helper bodies.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12.3, pyelftools 0.33.
Run from repository root with fresh work directories. The two independent
offline builds use 16 units, ThinLTO, opt-level 3, overflow checks and
saved objects. Both reproduce comparison.json and bodies.bin. Add --write
to the first object check to regenerate. See offline.log for the results.

```sh
p=research/work-items/RE-005-i3912-rmp-action-input
bash "$p/build.sh" work/act25a work/act25depsa
bash "$p/build.sh" work/act25b work/act25depsb
python3 -B "$p/check.py" --build work/act25a
python3 -B "$p/check.py" --build work/act25b
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Register with check.py --register and make catalogue. The remaining
transitive helpers, final linkage, callers, runtime behavior and whole
component identity remain open. No gate change. Next compare the
1087-byte enum readers behind indices 27 and 79.
