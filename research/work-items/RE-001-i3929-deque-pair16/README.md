# Collect deque rows containing a vector of 16-byte items

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-alloc.

Run `python3 research/work-items/RE-001-i3929-deque-pair16/verify.py`
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Compile one insertion case from the
[library](../RE-001-node115-alt-l1map-library/) with the workspace
jem_abi stand-in. Three and the two-word element model layout only.

0x515d00c and 0x516530c call 0x5b8a0c0. The deque conversion uses
32-byte rows. Two inner releases shift the capacity left by four,
as does the unwind helper at 0x5b162a0 on both legs. The one-word
control at 0x5b877d0 differs at +568 and +684.

Only the 724-byte conversion counts. 702/724 raw, 696/696 fixed.
Resolve seven placements and test one flipped bit per byte.
