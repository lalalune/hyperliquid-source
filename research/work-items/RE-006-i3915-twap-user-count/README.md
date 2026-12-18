# RE-006 #3915 · Per-user TWAP count

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3fa7fb07e4, MIT. What value does the paired registry scan test
when it checks the two tracker lookups?

## Static evidence

ELF VAs, exclusive ends. The verifier follows ten call sites from five
caller FDEs. The two column headings identify full callee FDEs.

| Caller | 0x5a1d230..0x5a1d4f9 | 0x5a1d500..0x5a1d7c9 |
|---|---|---|
| 0x560f890 | 0x560f9df | 0x560f95e |
| 0x57c9f60 | 0x57ca358 | 0x57ca3a8 |
| 0x57ca550 | 0x57ca7e4 | 0x57ca825 |
| 0x57caa40 | 0x57cacd4 | 0x57cad15 |
| 0x57caf30 | 0x57cb328 | 0x57cb378 |

[The paired scan](../RE-001-node115-registry-paired-scan/README.md)
tests RAX for nonzero at 0x560f963 and 0x560f9e7.
[The user-state scan](../RE-007-node115-dex-registry-user-state-scan/README.md)
left the internals unresolved. The other four callers use the
0x5a1d230 return as the running total, then add 0x5a1d500 results
with overflow handling. For instance 0x57ca3ad adds R13 to RAX.
The +0x188 position within a 0x200-byte row and the two user maps
correspond to the [TWAP tracker](../RE-006-i3915-twap-cancel-all/README.md).

Both bodies search the 20-byte key at tracker +0x18 and +0x38.
Tree comparisons call R12 at +0x91 and RBP at +0x1e1. Ring searches
call 0x57f4ac0 at +0x10d and +0x25d and index 56-byte rows.
Misses contribute zero. Hits read the nested collection length at
value +0x18. At +0x29f the two lengths are added. RAX is initialized
to all ones and two consecutive cmovae instructions select the sum
on no carry. This identifies a saturating count. A user present with
two empty maps still contributes zero. The heap and individual IDs
are never traversed. Live and secondary names, spot versus perp
ownership and original types are inferred from the calling paths.

## Comparison

[count.rs](count.rs) uses the heap layout of the TWAP sweep and the
digest-checked priority-range map. The explicit overflow path follows
the arithmetic pattern in [slab-row](../RE-006-i3915-slab-row/slab.rs).
Using saturating_add alone produced 703 bytes. An overflowing add with
a saturation fallback produces 713. Two fresh builds agree. Exactly
the two target FDEs agree across the 697 bytes outside the four RELAs.
Each is 699 bytes raw-equal and all 713 placed. The verifier uses the
#115 destinations, addend -4 and signed PC-relative placement, without
text masks. GOTPCREL loads use the memcmp GLOB_DAT at 0x64dfb50.
The two distinct search symbols agree with the same 455-byte helper
after placing their five memcmp fields. No additional helper credit.

The 24-byte CIE matches. The linked FDE matches after removing four
trailing zero bytes of compiler alignment padding, updating the length
and placing CIE distance and initial PC. No LSDA or vtable operand.
[windows.json](windows.json) retains differences, symbols, caller
bytes, placements and frames. [unplaced.bin](unplaced.bin) preserves
the original compiler symbol and [bodies.bin](bodies.bin) concatenates
the placed copies in ascending VA order.

Five host tests cover layout, empty and absent users, equal IDs across
both maps, heap independence and arithmetic boundaries. The overflow
test calls the arithmetic directly. It does not construct an impossible
allocation. Per FDE, 713 byte corruptions, four incorrect destinations
and four malformed compiler inputs are rejected. External memcmp and
full caller behavior remain open. No acceptance change. Next trace
the count consumers' thresholds.

## Reproduce

Rust 1.95.0 standard-library rlib, edition 2024, PIC, overflow checks,
opt-level 3, 256 codegen units, save-temps and inline threshold 250.
Static analysis only. Versions and results in [offline.log](offline.log).

```sh
d=research/work-items/RE-006-i3915-twap-user-count
mkdir -p work
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 "$d/verify.py" --write --register` and `make catalogue`.
