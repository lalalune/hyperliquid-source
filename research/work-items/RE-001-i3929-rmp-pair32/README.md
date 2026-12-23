# RE-001 #3929 · Four MessagePack newtype writers

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Static comparison only.

| Function | Parent call | Repeated element call target | Diagnostic |
| --- | --- | --- | --- |
| 0x52f0a10 | 0x5a09da2 | 0x5a0b0a0 | 0x93a162 |
| 0x52f4110 | 0x4d7aad2 | 0x4d7b600 | 0x915f84 |
| 0x52f4ac0 | 0x5913ebf | 0x5915b40 | 0x937ad8 |
| 0x52fcd20 | 0x5914f2f | 0x5915330 | 0x937ad8 |

Run `python3 research/work-items/RE-001-i3929-rmp-pair32/verify.py`
from the repository root. Use the [p19 g2 harness](../RE-002-node115-p19-l1map-rmp-encoders/harness/g2/)
with plain records and an additional SideMap root. Add two skipped
u64 words to the row. This tests the stride only. The actual fields
and implementations of the four element writers are outside the claim.

Build locked and offline with rustc +1.95.0, x86_64-unknown-linux-gnu,
ThinLTO, 16 codegen units and a no-op linker. Use a borrowed copy of
rmp-serde's fallible writer with write_all forced inline. In temporary
sources mark write_array_len inline and serialize_newtype_struct
inline(never). The final crate uses LLVM inline and inline hint thresholds
240 and 275. The 225/275 build kept a separate length call and the
255/275 build inlined allocation work. Both matching configurations
agree after omitting compiler hashes and LLVM suffixes from labels.

The shared harness pins rmp 0.8.15 since 006d790953, so this build does too. The
bodies and records are byte-identical to those of the earlier rmp 0.8.14 build.

The calls at +205 and +233 share a destination at each site. Between
them the pointer advances 32 bytes. Comparison with the registered
16-byte neighbor 0x52fc590 fails only at +223. Check the diagnostic
text, length writer, tuple end, finish_grow and reserve destinations.
Each of 1992 one-bit changes breaks a fixed byte or a resolved operand.
1903 bytes agree before placement including all 1880 fixed bytes.
