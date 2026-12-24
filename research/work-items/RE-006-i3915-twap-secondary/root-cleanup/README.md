# RE-006 #3915 · TWAP account removal during unwinding

Orderbook, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Replayed at 22ab735b520da926c0c975091183863ec088e6a2. MIT. Static only.

## Evidence

The account-root comparison assigned the destructor address without
distinguishing the local clone from the external body. In both remove_kv
FDEs at ELF VAs 0x51f4fe0 and 0x51f50f0, the LSDA maps +0xc6 for
40 bytes to +0xf0. There 4889c3488d7c2428 saves the exception and
addresses the map at rsp+40. The call at +0xf8 reaches 0x51ba0c0.
The protected call itself maps to +0x105. Both roots and the leaves
0x4d25fe0 and 0x4d17e10 end with ff15 through slot 0x64df4c0.

## Implementation and comparison

Two clean builds agree. At 0x51ba0c0..0x51ba16b the compiler's local
clone still differs at 125 bytes after placement, starting at +9.
The external definition for the same reconstructed Alt map matches
164/171 raw and 171/171 placed, including the calls through 0x64df4a0
and to dying_next at 0x51e11e0. Its CIE and placed FDE agree.
This supports a layout and destination, without establishing which
object the original linker selected.

The pinned libcore panic_in_cleanup at 0x1680cab calls 0x1680e40
then 0x1680d00 via slots. The latter calls rust_begin_unwind and
has a second call to 0x1680e23, which reaches 0x1680c90 and back
to 0x1680d00. Five full bodies give 110/150 raw and 150/150 placed.
comparison.json retains raw hex, FDE bounds, offsets, both strings,
panicking.rs locations 233 and 225, and nine RELATIVE destinations.
PC32, PLT32 and GOTPCREL use destination minus field VA minus four.
No masks. Each byte flip and each changed code destination (+8)
fails equality. Seven host tests cover normal removal and drain.
No runtime panic test or captured execution. Existing dependency
coverage overlaps all six. No registration or gate requested.
Concrete types, dynamic allocator implementation and whole ELF remain
open. Next check the live outer removal tree path against the secondary one.

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.32, Capstone
5.0.7 and rustc 1.95.0. The parent cursor build pins secondary.rs
and priority-range mymap.rs. Exact four-unit ThinLTO object flags
and archive identity are in comparison.json. No Cargo or final link.
The comparison checks the recorded result unless passed --write.

~~~sh
set -eo pipefail
d=research/work-items/RE-006-i3915-twap-secondary
u=$d/root-cleanup
export PYTHONPATH=work/elf3915:$d/ring-call-closure:$d/removal-unwind:$d/demotion-thin:$d/cursor-layout:$d/account-tree:$d/account-ring:$d/account-root:$d/account-leaf:$d/account-balance:$d/account-cleanup:$d/cursor-panic:$u
python3 -Bu "$u/chain.py"
t=$(mktemp -d work/repair3915.XXXX)
cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"
cat "$d/secondary.rs" "$d/account-leaf/drain.rs" "$d/account-cleanup/nested.rs" >"$t/tests.rs"
rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests"
"$t/tests" --test-threads=1
(cd "$u" && sha256sum -c MANIFEST.sha256)
~~~
