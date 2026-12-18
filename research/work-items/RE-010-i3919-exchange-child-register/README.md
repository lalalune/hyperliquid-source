# RE-010 #3919 | How does question registration consume validated children?

Exchange allocation, rust-alloc dependency. Static Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 6b78e5571aa9d3e013afa1dbb309cea6f90df3b4. Independent
MIT probe with the existing allocator adapter. No gate requested.

## Evidence

ELF virtual addresses, ends exclusive. The .text E8/E9 scan finds one
direct call to each of the first three destinations below. The checker
verifies the contexts and real FDEs. Indirect callers remain possible.

| Caller | Call | Destination |
| --- | --- | --- |
| 0x2c5fa80 | 0x2c603f4 | 0x27857a0..0x27858b8 |
| 0x27857a0 | 0x27857fb | 0x231b030..0x231b205 |
| 0x231b030 | 0x231b085 | 0x2706850..0x2706b57 |
| 0x2706850 | 0x27069a1 | 0x2c5d4b0..0x2c5eca6 |
| 0x2c5fa80 | 0x2c6035c | 0x2c5d4b0..0x2c5eca6 |

The [outcome handler](../RE-010-node115-outcome-handlers/README.md)
calls the same helper first for the fallback, then once per consumed
child until failure. After each 48-byte move, the cursor advances before
the call. The four captures supply a context pointer, 20 copied bytes,
a word and an XMM scalar. The pair is passed in R8 and a fresh pair of
owned labels in R9. At 0x2706911 and 0x270691c the loads read the last
byte and first two bytes of `Yes`. At 0x270693b the store of 0x6f4e spells
`No`. The first label uses 3 allocated bytes and the second uses 2.

An empty iterator reaches 0x27069e2 without allocating. Tag 0x1a2
at 0x27069b6 permits an eight-byte write at the output cursor. Output
never catches unread input. The first other tag stops the loop, drops
any previous residual and replaces it. The collector resets the source
iterator before releasing unconsumed pairs and returns the original
allocation with capacity multiplied by six and length equal to the
number of successful writes. On failure 0x278582c propagates the
residual and frees the output. On success the caller walks eight-byte
entries at 0x2c6045f, calling 0x2c21ec0 at 0x2c60471. Interpreting the
words as registration IDs is an inference. Original field names, the
scalar type and the implementations of register and error drop are open.

## Implementation and comparison

Two fresh builds agree. Both complete STT_FUNC bodies match after
placing only the compiler relocations. Zero raw-equal, two qualified,
zero unmatched in this two-function sample.

| VA | Raw | Outside fields | Placed | Placed FDE | LSDA |
| --- | --- | --- | --- | --- | --- |
| 0x231b030 | 443/469 | 441/441 | 469/469 | 88 vs 84 | 32 B |
| 0x2706850 | 727/775 | 723/723 | 775/775 | 84/84 | 33 B |

Every field is four bytes, placed as destination plus addend minus
field VA. Direct destinations are observed bindings. GOT slots are
checked against ELF relative relocations. Addends are -4 except for
the last byte of the static label at +196, which uses -2.

| Body | Offsets | Kind | Destination |
| --- | --- | --- | --- |
| collector | 86, 451, 459 | PLT32 | 0x2706850, 0x2825ea0, 0x63f0a50 |
| collector | 176, 331, 422, 465 | GOTPCREL | sized free x3, panic in cleanup |
| fold | 196, 207 | PC32 | same three-byte object at 0x7c949e |
| fold | 338, 438 | PLT32 | 0x2c5d4b0, 0x277e390 |
| fold | 739, 763 | PLT32 | pair destructor 0x2774f50 |
| fold | 707, 747, 771 | PLT32 | unwind resume 0x63f0a50 |
| fold | 66, 591, 609, 726 | GOTPCREL | malloc, allocation error x2, sized free |

The initial inline literal produced a 762-byte fold with immediate
stores. A static str reference preserves both PC32 loads. Substituting
`Yas` and `NO` changes the separate data object and byte +239. Data-only
corruption also fails. For each body the verifier rejects one bit flip
per byte, a wrong symbol and changed addend per field, and both one-byte
extent changes. The same build places the already registered wrapper,
iterator destructor and pair destructor exactly. No credit for these
controls or the folds at 0x5867d20 and 0x58683b0, which call 0x55d8810
and 0x55d7010 respectively and use 0x5951270 for the residual.

Both placed 32-byte CIEs and both exception tables agree. The collector
FDE differs in length and four trailing no-op bytes. Shifting any frame,
CIE or LSDA VA fails comparison. Cleanup at collector +444 calls the
iterator destructor, with +463 for a second panic. Fold +615 handles
residual replacement and +751/+711 handle allocation failures. No
vtable use observed. Whole-image layout, helper closure and identity
remain open. Next trace 0x2c5d4b0 from both calls through its first
state write.

## Reproduce

Repository root, Linux x86-64, Python 3.12, pyelftools 0.33,
rustc 1.95.0 (59807616e), LLVM 22.1.2. Release opt-level 3, overflow
checks, 16 codegen units and ThinLTO. The unresolved helper declarations
allow static comparison only. Neither image is executed. The verifier
uses frame and comparison routines from the vote-fold packet.
`bodies.bin` preserves the unplaced objects. `census.json` holds the raw
target, bindings, frame bytes, controls and xrefs.

```sh
p=research/work-items/RE-010-i3919-exchange-child-register
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all" cargo +1.95.0 rustc -j 4 --quiet --release --offline --locked --manifest-path "$p/probe/Cargo.toml" -p exch --lib --target-dir work/child-register -- -Csave-temps
python3 "$p/census.py" >work/child-register.log
cmp "$p/offline.log" work/child-register.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x231b030 --stop-address=0x231b205 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2706850 --stop-address=0x2706b57 artifacts/node/115/hl-node
```
