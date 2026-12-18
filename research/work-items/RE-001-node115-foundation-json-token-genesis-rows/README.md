# RE-001 #3906 · JSON token genesis rows

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cd48e6e269. Which cleanup uses the entire token row and
which starts at its value?

## Evidence

ELF VAs. The complete FDE spans [0x37486a0, 0x374895b). The reader
at 0x406a900 references the 14-element SpotClearinghouse description.
The calls at 0x406b3b5 and 0x406cd09 lead to 0x3c9f150. This dispatcher
calls the object arm at 0x3c9f382 and the sequence arm at 0x3c9f241.
Both reach 0x40149d0 via seeds 0x3f48e00 and 0x3f6a610 respectively.
That reader references the three-element TokenGenesis description at
0x40155bd. Both visitors call the same collector at 0x3cb2b50.
Growth through 0x64e66d0 resolves to 0x43bbdb0 with 96-byte stride.

Two 488-byte destructors have different input pointers. At +0xc,
0x3d95e10 loads from rdi+8 and 0x36de6d0 loads from rdi. Both visitors
use the first in the loop over buffered rows and the second on unwind
from growth. This agrees with an eight-byte key prefix and a distinct
cleanup for an uncommitted value.

## Implementation and comparison

The MIT probe uses Token, TokenGenesis and L1Map from
RE-008-alt-oracle-hip3-template. Taking the value destructor address
retains separate row and value cleanup. The probe never calls it.
Keeping only the pair destructor in a mixed probe produced a 699-byte
candidate with 476 raw bytes equal, different register allocation and
a wrong cleanup binding. A second key for the same value produced 715
bytes. Both fail. With the value destructor retained, two clean builds
agree on 634/699 raw bytes and 627/627 outside 18 four-byte fields.

The has_next_key, value seed, growth, collector, custom error and vector
drop helpers qualify separately. The unsigned key parser measures
175 versus 184 bytes. Row and value drops measure 161 and 160 versus
488 each. Replay checks end, key and value errors, capacity and duplicate
branches and rejects exchanging the destructor destinations. Exact key
type and inner map layouts remain inferred. Next trace the unresolved
inlining of the two inner map destructors.

## Reproduce

One relocation-qualified visitor, zero raw-equal functions. No helper or
sibling window credit. census.json records raw and compiled hashes, every
PC32, PLT32 or GOTPCREL field with addend -4, destinations, helper
measurements and exception data. The LSDA bytes agree. The CIE and FDE
comparisons treat the personality, CIE reference, initial PC and LSDA
pointer separately. Replay checks the duplicate key literal, a one-byte
shift, an opcode flip, each displacement mutation and valid but incorrect
destinations. No recursive helper, data, vtable or whole ELF closure.
No gate change.

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
Capstone 5, pyelftools and GNU c++filt. Use fresh build directories from
the repository root. Cargo.lock and build.sh select offline release
ThinLTO, 16 codegen units, overflow checks and v0 symbols. Static only.
Neither the captured program nor the probe binary runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-token-genesis-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/gnb26-$i"; done
python3 -B "$p/replay.py" work/gnb26-1 work/gnb26-2 >work/gnb26-replay.log
cmp "$p/offline.log" work/gnb26-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.
