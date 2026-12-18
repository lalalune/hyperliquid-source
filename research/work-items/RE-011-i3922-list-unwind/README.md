# RE-011 · Transaction list cleanup across two landing pads

EVM JSON-RPC #3922, rust-core model. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout aa0a82629d1bb49de824538e600575c3403b977d.
All addresses are ELF virtual addresses.

Does the out-of-line cleanup at 0x22fe0f0 distinguish full transactions
from fixed-size hash rows in the same way as the caller at 0x22ff670?

## Evidence

The caller's LSDA at 0x20cdfc has entries 74 03 8c 02 00 and
af 01 05 87 02 00. A failure at +116 reaches +268 and then the
list cleanup call at +309 with RBX+0x370. Failure in the normal
full-vector call at +175 goes to +263 and jumps past that cleanup.
This avoids dropping the same list twice.

The normal branch reads the tag from RBX+0x370. Tag zero passes
RBX+0x378 to 0x23130f0. Tag one reads capacity there and scales it
by 32. In the 48-byte wrapper, the zero test selects the full-vector
tail at +39. The comparison against one uses EAX. The model assumes
valid enum tags and makes no claim about malformed words.

The [probe](probe.rs) models 560-byte rows with an opaque potentially
unwinding drop at +80. The 194-byte vector helper matches outside six
object fields. Both paths call 0x23012b0. The helper LSDA maps its
call at +48 to +113. Existing [vector](../RE-002-node115-zforks-wave4-byte-matches/README.md)
and [payload](../RE-002-node115-thinlto-external-slots-link/README.md)
windows receive no additional credit.

[Records](records.json) retain 41/48 raw and 40/40 non-field matches
for the wrapper. GOTPCREL at +34 resolves to 0x64df4a0 then 0x635de30
via RELATIVE. PLT32 at +44 reaches 0x23130f0. Each field has width
four and addend -4. Single-bit changes at every byte fail comparison
or destination validation. A 16-byte row control changes only +29.
The exact payload fields are unknown. Next trace writes to the tag
to constrain the remaining variants.

## Reproduction

From repository root with pinned node and FDE index, Capstone 5.0.7 and
Rust 1.95.0 for x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-011-i3922-list-unwind/verify.py
    PYTHONPATH=tests python3 -m unittest test_list_unwind_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The [replay](offline.log) uses O3, ThinLTO, overflow checks and one
codegen unit. The model consumes the active storage once. Neither the
unlinked probe nor captured code is executed.
