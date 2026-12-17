# RE-001 / foundation · Following the lower-half drop tails across block orders

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree at commit `5dab5dcad0157996baa645e1ae483d00d73a4278`.
This follow-up uses the [parent packet](../README.md)'s unmodified MIT harness
outputs (rustc 1.95.0 ThinLTO). It addresses the sixteen ranges excluded from
the same-body comparison in PR #11284. No dependency on that PR.

## Question and result

Can the one-codegen-unit form of the capacity-niche destructor be tied to a
registered 16-codegen-unit form even though the branch order differs?
The fixed pairs are witnesses, not a claim of a unique choice. At the reference
revision none of the 16 candidate ranges intersects a registered node115 window.

All 16 candidate FDEs (652 bytes) reproduce the CGU1 object outside its two
four-byte relocation fields. Their peers independently reproduce CGU16. After
NEG, overflow selects the tree at +8. Zero returns. The remaining inputs take
the small-row path. CGU1 uses JO/JB with an early RET. CGU16 uses JNO/JAE with
a final RET. The verifier checks both branch destinations and compares the
load/NEG and small-row instructions byte for byte across each pair. This
explains why a lookup keyed on identical compiler offsets missed these edges.

15 pairs jump to exactly the same tree entry. Across all 16 candidates there
are 11 distinct tree FDEs (9,295 bytes). Each contains four RIP-relative
references to the same allocator slot used by the parent, a location LEA and
an indirect call. ELF R_X86_64_RELATIVE addends resolve slots 0x64df4a0 and
0x64df830 to 0x635de30 and 0x1680c10, respectively. The existing registry
labels these _rjem_sdallocx and core::option::unwrap_failed. The ESI size
constants are consistent with leaf and internal nodes differing by 96 bytes.
The three stride-32 rows separate into 336/432, 368/464 and 320/416 bytes.

### The distinct-address pair

0x2303d10 jumps to 0x2473980. Its peer 0x3ced890 jumps to 0x3937960.
Both callees span 829 bytes. The 805 bytes outside the six disp32 fields
agree. Four allocator references and the failure slot agree by VA. The
location records at 0x642fba8 and 0x646ebc0 differ in address but both
relocate to 0x43a956 with the same 95-byte Rust source path ending in
alloc/src/collections/btree/navigate.rs, line 600, column 48. This pair
remains distinct even after resolving those records.

## Reproduce

Run from the checkout root with Python 3.14.5 and Capstone 5.0.7 (tested on
macOS arm64). Reads the captured ELF as data. No network or target execution.

    make fde-index
    d=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings
    python3 "$d/verify.py" >work/tail-bindings.log
    cmp work/tail-bindings.log "$d/offline.log"
    (cd "$d" && shasum -a 256 -c MANIFEST.sha256)

offline.log gives half-open VAs, row strides, offsets into bodies.bin, jump
targets and sizes per pair. ELF section headers translate VAs to file offsets.
A flipped opcode must fail the object comparison. A flipped displacement must
change its destination. Swapping in a different stride-32 child must fail the
child comparison. For same-VA pairs the child is shared, so only the distinct
pair supplies an independent cross-address comparison of child instructions.

No new windows, placed bytes or acceptance gates. This checks direct edges
and referenced data. It does not prove the original enum, K/V types, live
allocator bindings, unwinding equivalence or caller ownership. Recovering
typed callers would further constrain the layouts.
