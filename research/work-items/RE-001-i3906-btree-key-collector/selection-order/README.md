# RE-001 #3906 — What order do the two selection branches share?

Foundation utilities, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working and reference tree `2fbe341173b161355d9992ac3e058aefd1ae8ff1`.
Only this packet changes. The sibling row-project-44dcd90 probe used a
map as a 24-byte output witness. RE-001-i3917-bridge-selection-sets
identified a ranked set on the scan branch. This checks the other branch
through the actual insertion call, then rebuilds their common caller.

## Evidence

offline.log retains the ELF VA bounds from readelf, five calls, both
comparisons and the shared dynamic import. All six FDEs decode to their
ends. Only the indicated paths are interpreted.

* The selected-key branch at 0x44dcef1 enters 0x457c740. Its 0x457c85b
  call passes a vector iterator and accumulator to 0x3d3a190. That loop
  copies 32 bytes, calls 0x3900ef0 at 0x3d3a1da and advances by 32.
  The registry's hashbrown fold at this address is a layout match.
  Binding its masked call to the actual B-tree search changes the
  interpretation for this caller. See RE-002-node115-alloc-p03-drop-layouts
  record 31 and RE-011-i3922-evm-rpc-server-macro record 103.
* At 0x3900f20 and 0x3900f84, search transforms the first word of
  the incoming and resident keys. A clear sign bit is set, a set sign
  bit selects the inverted word. Unsigned comparison breaks unequal
  ranks. Equal ranks reach memcmp at 0x3900fb3 on 20 bytes at +8.
  Equality returns via 0x3900ffd. The descent reads children at +0x170.
* The other call at 0x44dcf38 reaches 0x451f270 and its small sort
  calls 0x4363680 at 0x451f354. The same rank operation and unsigned
  less-than test precede a 20-byte tie comparison at 0x43636f5.
  Both indirect calls resolve to GLOB_DAT 0x64dfb50 (memcmp).

## Reproduce

From the repository root with work/ present run

    d=research/work-items/RE-001-i3906-btree-key-collector/selection-order
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42, rustc 1.95.0
(59807616e, LLVM 22.1.2). The script contains exact build flags.
Only the independent Rust model tests execute. No captured code runs.

## Implementation and comparison

selection.rs models a set of ranked keys. Replay substitutes this output
only, preserving the scan input map in the sibling callback. Two ThinLTO
builds give the same complete project symbol as the original body.bin,
467/481 bytes raw. Resolving the four PLT32 fields in offline.log by
S-4-P reproduces 481/481. One qualified, zero raw-equal and zero
unmatched callback bodies. No additional window or denominator credit.
This equivalence demonstrates why the caller alone cannot identify the
result type. The two comparison paths supply the additional evidence.

The model checks ascending bit patterns across signed zeros, subnormals,
infinities and NaN payloads with each address byte distinguished. It
compares repeated batch insertion to sorted construction at lengths
0, 1, 2, 20, 21, 64, 65 and 210. Removing inversion, reversing order
or ignoring byte 20 each fails the test. These are synthetic fixtures.

## Limits

The bit ordering is observed. Floating-point meaning, nominal type and
set versus equivalent unit-valued map remain inferred. No new comparison
of helper bodies, unwinding, vtables or whole ELF. No gate request.
Next compare the linked-batch handoff and cleanup in 0x457c740.
