# RE-001 #3929 · Tuple displacement in a #115 map result

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static disassembly and offline compilation.

The decoder at 0x3162120 calls 0x300e940 at 0x3162c82, 0x3162f40,
0x3162f4f and 0x3162f61. The result word is at +24. The error
discriminant follows at +32 and its payload at +40. The signed
table at 0x656f24 and the seven object relocations both select
offsets 58, 58, 193, 193, 193, 167 and 167. The first arm
advances the receiver by 40 before jumping to 0x3025e80.
Comparing the same object against the earlier 0x18874a0 body
finds a load in that arm, differing at +59 and +60.

On normal and unwind paths the capacity is shifted by three
then multiplied by nine via LEA. Thus each entry occupies 72
bytes. The probe uses a 20-byte prefix plus alignment and a map
with a 56-byte value as one witness. Neither the prefix identity
nor the original field names follow uniquely from a destructor.
A future comparison can constrain the types from the insertions.
The static probe follows the layout hypothesis of the
[state decoder](../RE-008-alt-state-type-decoders/).

Run `python3 research/work-items/RE-001-i3929-tuple-map-payload/verify.py`
from the indexed checkout. The locked Rust 1.95.0 build uses ThinLTO,
16 codegen units and a no-op linker. Symbol labels discard v0 crate
IDs, anonymous constant hashes and LLVM suffixes. The unplaced
object agrees at 230/265 raw and 229/229 fixed bytes. Check nine
operand destinations separately and flip one bit at every position.
Neither the node nor the compiled probe runs.
