# RE-007 #3916 · Book price callers and the #115 risk median

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `00efe93c37332eb1bddaae5e4ee298a6e3a2415a`. Risk child median, with two
orderbook callers. Only this README, verify.py, offline.log and their manifest
change. Static offline analysis only.

## Question and prior evidence

Can both registered price methods call the reconstructed stable median in
one build and reproduce the cleanup entries on both sides of the calls?
[Book comparison](../RE-004-p15-book-reference-price/README.md) used a
323-byte unstable sort stand-in. [Risk median](../RE-007-i3916-risk-median-rebuild/README.md)
compared a 340-byte callee with an argument-length driver. Neither comparison
required the caller relocation symbol to be the reconstructed callee in the
same object build or compared these three language-specific data areas (LSDAs).

The seed catalogue is empty. A focused .text E8 displacement search for
0x452aec0 yielded candidates 0x369aef5, 0x38b9daf, 0x38d272f, 0x38d281f,
0x3c11816, 0x422d693 and 0x447a86f. Only the third and fourth are tested
here. The byte catalogue already lists node115-p15-book-price-38d26a0
and node115-p15-book-price-38d2790. The risk callee is a candidate for
coordinator review with the prior median packet. No new caller coverage
or gate requested.

## Reproduce from repository root

```sh
make doctor
make verify
P=research/work-items/RE-007-node115-new24-child-risk-003-proof
mkdir -p work
python3 "$P/verify.py" > work/replay3
cmp "$P/offline.log" work/replay3
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Base doctor and verify passed (exact rebuild readiness false, 16942 packet
manifests checked). Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc
1.95.0. Two clean replays yielded identical stdout. Cargo stderr includes
unused stand-in fields and vendored allocator cfg warnings.

The verifier stages the existing src/node115-risk-median manifests, lock and
global allocator in a temporary directory under work. It resolves existing
relative vendor paths, retains the child library, and substitutes the book
harness exercise entry for the driver. It appends the MIT book harness items
from harness/ob/src/lib.rs excluding its median. No new dependency. Each replay
runs `cargo +1.95.0 build --offline --locked --release -j2 -q` twice with
`RUSTFLAGS="-C symbol-mangling-version=v0 -C save-temps"` using the parent
release profile (ThinLTO, overflow checks, 14 units, dependencies 256).
Only the second build removes pub from the child function. No linked
executable is run. The log preserves the private build object bodies and
ELF relocation fields with abbreviated referents. Symbol equality for the
median is checked before abbreviation.

## Observations

Public visibility yielded two 233-byte callers with GOTPCREL at +145.
Private visibility preserved both registered source hashes and gave PLT32
at +144 to the same defined median symbol. The direct calls at +143 end
at the exclusive end of each protected interval. The preceding append
stores the +0x108 word, increments r14 and passes the vector pointer and
updated count in rdi and rsi. A nonzero return replaces the saved word.
The first call distinguishes the twins via 0x46df5c0 versus 0x46df360.
The median's sort call uses slot 0x64e91d0 relocated to 0x36eeba0.

| FDE start | Raw equal | Equal outside RELA | Protected interval | Cleanup |
|---|---:|---:|---|---|
| 0x38d26a0 | 207/232 | 204/204 | [0x38d270d,0x38d2734) | 0x38d2763 |
| 0x38d2790 | 207/232 | 204/204 | [0x38d27fd,0x38d2824) | 0x38d2853 |
| 0x452aec0 | 312/340 | 312/312 | [0x452afaa,0x452afbb) | 0x452affb |

The verifier reads the indexed FDEs from .eh_frame, checks CIE encodings,
PC-relative start, extent and LSDA pointer, and checks linear decode and
local branch boundaries. Object .eh_frame PC32 relocation pairs associate
the text and exception sections. All 60 exception-section bytes agree
including four total padding bytes. Each middle action-zero entry protects
the call and leads to a cleanup with a call via 0x64df4a0 and direct
_Unwind_Resume PLT call. The caller cleanup skips deallocation for zero
capacity. This supports separate cleanup of the median copy and caller
vector if unwinding crosses these sites. It does not imply an actual throw.

Raw differences are recomputed from hashed object and target bodies.
Only 21 four-byte RELA fields are excluded, each with addend -4 and a
checked target call destination or slot. Of 804 bytes, 726 agree raw and
720/720 agree outside fields. Flipping bit zero of the second caller's
masked displacement fails destination validation. Flipping the low landing
pad bit in its LSDA fails range mapping. Both controls operate on copies
after authentication.

## Limits

Private placement is sufficient under this profile. Original visibility,
crate boundaries and build provenance remain unknown. Book names, types,
bulk functions and best-price stand-ins come from the earlier model.
Helper addresses and slots establish edges only. No helper body equivalence,
full control-flow reachability, CFI equivalence, runtime path, whole ELF
or additional gate is claimed. Can the registered best-price implementations
replace both stand-ins while retaining these direct calls and cleanup ranges?
