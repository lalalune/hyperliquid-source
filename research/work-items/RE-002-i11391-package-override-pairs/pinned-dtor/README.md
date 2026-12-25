# RE-002 #11391 · GCC sized delete and the pinned manager destructor

Foundation / native-libraries. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base 5405c6ae505deb1b930082bbc3cfdb00dcc35fac.

## Reproduce

From the repository root on Ubuntu x86-64 with GCC 13.3.0, libstdc++,
binutils 2.42 and Python 3.12.3 run

    d=research/work-items/RE-002-i11391-package-override-pairs/pinned-dtor
    make fde-index
    python3 "$d/replay.py" > work/dtor91.log
    cmp work/dtor91.log "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Two static builds per replay, no binary execution. The MIT caller invokes
the existing RocksDB 8.1.1 header destructor directly. Vendored code keeps
its original licensing. The log gives flags, object hashes and relocations.

## Evidence

RE-001-sorted-unique-clear-50470-115 mapped the behavior. The sibling
pinned-sort-callers reached dispatch. Here the compiled caller reproduces
the whole FDE 0x5d50470..0x5d506a8 exclusive, including the code beyond the
backward jump at 0x5d505f4. ELF file offset is VA minus 4096.
The first equal pair requires equality at 0x5d50643 and 0x5d5064c.
After the first duplicate, either inequality at 0x5d5069b or 0x5d506a0
leads to the two stores at 0x5d50678 and 0x5d50680. Equal pointers with
different callbacks survive. The last retained pair plus 16 bounds
dispatch at 0x5d50580. This agrees with std::unique over the pair in
db/pinned_iterators_manager.h. No dispatch target identity assumed.

## Implementation and comparison

GNU ld places three sort sections and the caller at observed addresses.
The absolute inputs are the sized delete PLT entry and inferred base
destructor address. Six rel32 fields resolve normally. No byte masks or
patches. The default -O3 C++17 build matches 568/568 bytes. Changing
only -fno-sized-deallocation produces two _ZdlPv references instead of
_ZdlPvm and moves all six relocations. Reject this variant at object
comparison, without assigning the wrong symbol to the target PLT.
Truncation, two second-field displacement flips, an indirect call
displacement flip and a tail jump change all fail raw equality.

## Results and limitations

One complete caller matched in this fixed layout. This discriminates a
GCC option in this harness only. The native census already covers this
range. No additive coverage, registration, Rust implementation or gate.
Unwind payload, indirect callbacks, original build flags, linker choice
and integrated layout remain open. Next replace the absolute Cleanable
binding with its compiled definition and compare both sides of the jump.
