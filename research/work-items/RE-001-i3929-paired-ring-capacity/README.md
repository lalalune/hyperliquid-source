# RE-001 #3929 · Two 277-byte map result cleanups in #115

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Offline only.

The equal function lengths hide a difference in allocation size.
Swapping the two compiler sections leaves precisely offsets 165
and 256 unequal after placement fields are excluded. In both the
ordinary and exceptional exits, a shift by four or five followed
by a threefold LEA gives the observed row width.

| Parent | Cleanup | Table | Ring drop | Iterator drop | Bytes per row |
| --- | --- | --- | --- | --- | ---: |
| 0x32a4460 | 0x3001470 | 0x655d50 | 0x458eff0 | 0x393f740 | 48 |
| 0x31942c0 | 0x301ee60 | 0x6587a4 | 0x4590880 | 0x393b100 | 96 |

Each parent supplies three calls. Both tables and their compiler
relocations select offsets 65, 65, 231, 231, 231, 172 and 172.
The error arm advances the receiver by 16 and jumps to 0x3025e80.
The probe retains separate iterator and deque consumers as in
RE-001-node115-json-row96. Several field layouts can have these
strides. Comparing the child destructors is still needed to
constrain ownership within a row.

Run `python3 research/work-items/RE-001-i3929-paired-ring-capacity/verify.py`
from the indexed root. The locked Rust 1.95.0 probe builds offline
with ThinLTO, 16 codegen units and a no-op linker. Strip crate IDs
and LLVM suffixes only in symbol labels. Across both unplaced
compiler sections 503/554 raw and 498/498 fixed bytes agree.
Resolve 14 operands and mutate all 554 positions independently.
No captured binary runs.

The window at 0x301ee60 belongs to
[an earlier packet](../RE-001-node115-p06-state-drops-ptr/), which built
the same body first. The check requires that window to have the same
extent and target digest, and registers only 0x3001470.
