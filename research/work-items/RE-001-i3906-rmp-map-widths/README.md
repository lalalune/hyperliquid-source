# RE-001 #3906 — List stride and tree identity in MessagePack maps

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Can the tree destructor identify the list stride? The 22 complete
reader result functions in [the replay](offline.log) give counterexamples
in both directions. Each line lists the FDE, width, tree destination,
error table and seven local offsets.

* 0x30118d0 and 0x3014bb0 both select 0x392ea10 but scale by 20 and
  24 respectively. The shift followed by LEA multiplies by five or three.
* 0x300c5b0 and 0x30109b0 both scale by 16 but dispatch to 0x39340c0
  and 0x3935670. The tree child is therefore bound separately for
  each function. Concrete key and value identities remain open.
* At 0x3022010, 0x3022380, 0x3022ec0 and 0x3023290 a 24-byte
  prefix moves the capacity from +8 to +32 and the tree from +16
  to +40. The error stays at +8. Tags 0/1 forward +16 by address
  to the [IO drop](../RE-001-node115-residual-collection-drops/README.md)
  at 0x3025e80. The byte-release path and vector path share slot
  0x64df4a0 resolving to 0x635de30.

Rust models the list as fixed-width byte rows. Replay substitutes WIDTH
and sets shifted for the four prefixed bodies. It checks 66 caller
arguments, 154 table entries, existing child digests and a mutation
at each byte. Totals are 1881/2266 raw, 1826/1826 outside 110 fields.
No child or table credit. No captured code runs.

From the root with the pinned index, Rust 1.95.0 x86_64-unknown-linux-gnu
and Capstone 5.0.7, run

    python3 research/work-items/RE-001-i3906-rmp-map-widths/verify.py
    python3 -m unittest discover -s tests -p test_rmp_map_widths_115.py
