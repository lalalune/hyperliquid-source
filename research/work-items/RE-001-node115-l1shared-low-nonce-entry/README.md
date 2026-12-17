# RE-001 #3914 · Nonce lookup on admission

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 84cc960439. Static comparison of the complete .eh_frame FDE at linked
VA 0x3be7e80..0x3be7fb9. No change to component gates.

## What changed

The [earlier probe](../RE-001-node115-l1shared-low-nonce-lookup/README.md)
matched the instructions but both panic sites referenced a different source
filename. That counterexample remains reproducible. Here the exact same
committed Rust source and lockfile use rustc's directory prefix mapping for
the vendored IndexMap and hashbrown crates. The build uses the convention
of [RE-002](../RE-002-node115-utf8-want-link/rebuild.py) for the entire
crate directories. Rust emits the filename, source coordinates, panic
objects and displacements. The compile step receives no data from the ELF.
There is no linker placement or code patching.

Two clean builds produce the same linked .text and comparison records.
The entire filename (68 bytes) and line 202 column 26 now agree at
both references. All 285 bytes outside the seven four-byte displacements
match. 286 of 313 bytes match raw. See records.json for the raw bodies,
difference offsets, symbol sizes and resolved addresses. body.bin contains
the complete linked Rust symbol.

## Observations

The admission slot at 0x64e7ee8 has a RELATIVE relocation to the lookup.
The code loads hash keys at tracker +0x110 and +0x118 and passes the
table at +0xf0 to find. Both success paths shift the row number by six.
On a miss the new value is initialized with words 0, 8, 0, 0. This agrees
with the empty VecDeque of u64 inferred in the earlier probe. The
[map dossier](../RE-010-node115-nonce-map-identity/README.md) connects
this layout at +0xd8 to the serialized nonce map.

The verifier uses the compiled .rela.text kinds and addend −4, checks
instruction forms and resolves both operands in each pair. The stripped
target uses instruction forms for static kinds and .rela.dyn for pointers.

| Offsets | Kind | Evidence for the target destination |
| --- | --- | --- |
| 37 | PLT32 | IndexMap hash at 0x4717440. Both use SipHash initialization and a raw 20-byte key. The probe inlines two eight-byte reads and a four-byte tail. The target passes length 20 to its write helper. |
| 111 | PLT32 | RawTable find at 0x3ee6e80. Both are 300 bytes with identical first 226 bytes through the probe loop. |
| 229 | PLT32 | RefMut insert_unique at 0x3ec72b0. Matching entry code and 212 bytes including the 64-byte row write, address at +40 and tail at +56. |
| 284, 300 | PC32 | RIP-relative LEA of the same 24-byte Location at 0x6493b60. Both path pointers resolve through RELATIVE. |
| 293, 309 | GOTPCREL | Indirect calls via 0x64df620. Both slots resolve via RELATIVE to panic_bounds_check, target 0x1680cbf. The 61-byte routines agree outside their three internal fields. |

Callee names on the stripped side are inferred from the call contracts.
No helper receives credit. In particular hash is 388 versus 363 bytes,
and insertion is 1,036 versus 1,041 with different reserve and growth
call forms. Transitive helper identity, unwind equivalence and the full
component denominator remain open. A next check is whether sharing the
row type across crates reproduces those growth calls.

## Offline replay

From the repository root with rustc 1.95.0, Rust 2021, ThinLTO,
opt-level 3, overflow checks, four binary codegen units, jemallocator
0.6.0 and GNU linker option --emit-relocs as recorded in offline.log

```sh
p=research/work-items/RE-001-node115-l1shared-low-nonce-entry
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_l1shared_low_nonce_entry_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two builds each start with an empty Cargo home. Replay checks each
byte on both sides and all seven kinds (633 rejected mutations). Unit
tests also substitute a different path with the same suffix and redirect
find to insert while changing the destination record. The original Rust
tests check hit, miss, maximum nonce preservation and raw versus
length-prefixed key hashes. Only the reconstructed tests run.

Replay under a second checkout root changed three Rust symbol hashes and
the anonymous Location object's hash. The two builds within a checkout
must agree exactly. Across checkouts only those name hashes may vary,
with a one-to-one mapping. The lookup bytes, all helper digests, resolved
addresses, full path and .text hash must still agree. The tests reject
changing the symbol stem or renaming only one of the Location references.
