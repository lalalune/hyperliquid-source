# RE-006: core tuple Debug for the staking signer pair (0x4d99a50)

Issue 3915 (orderbook part p02). One node #115 window, 451 B, compiled from source with rustc 1.95.0
(opt-level 3, ThinLTO, codegen-units 16). It matches the target outside relocations; see offline.log.

## Observations (offline.log)
- 0x4d99a50..0x4d99c13 (451 B, one FDE) is reached only through the R_X86_64_RELATIVE slot 0x64a1828,
  slot +0x18 (fmt) of the &T-as-Debug vtable 0x64a1810. A code reference to that vtable is
  lea r14 at 0x4e0382d, inside the 535 B map Debug 0x4e03720 (not part of this packet).
- The body is core's tuple Debug through a reference: debug_tuple with an empty name, two fields at
  +0x0 and +0x15, pretty and compact branches with PadAdapter (vtable 0x64078f8), string operands
  "(", "(\n", ",\n", ", " and ")" (context.py prints them from the target).
- Both fields are formatted by one callee, 0x4d9bcd0 (346 B, <&Option<T> as Debug>::fmt printing
  Some/None), which calls 0x53d5310, registered as <&CSigner as Debug>::fmt (staking).
- verify.py: harness symbol <&(Option<CSigner>, Option<CSigner>) as Debug>::fmt is 451 B, byte-equal
  outside its 12 relocations (raw_equal 411 B), and its four calls resolve to a compiled
  <&Option<CSigner> as Debug>::fmt that is byte-equal to 0x4d9bcd0 (callees_equal=4). The five damaged
  copies are rejected; a clean rebuild reproduces the stored body.

## Inferences
- The value type is (Option<CSigner>, Option<CSigner>): Option<CSigner> is 21 bytes with alignment 1
  (second field at +0x15), and the element formatter calls the registered CSigner Debug.
- The code is core's generic tuple Debug, so the window is tagged dependency rust-core under
  component foundation, like the other core instances in the registry. It is not orderbook credit.

## Not shown
- The string and PadAdapter operands are core's own anonymous constants, imported through ThinLTO, so
  verify.py has no literal bytes from the harness to compare (literals_equal=0); context.py shows the
  target bytes, which are the strings core's DebugTuple writes.
- CSigner, H160 and their Debug/Display bodies in harness/src/main.rs are stand-ins; only the tuple
  formatter is registered. The owner of the map that holds these pairs (0x4e03720) is not established here.

## Reproduce
    python3 research/work-items/RE-006-node115-csigner-pair-debug/verify.py --self-test --rebuild
    python3 research/work-items/RE-006-node115-csigner-pair-debug/context.py
    python3 research/work-items/RE-006-node115-csigner-pair-debug/register.py   # from the repository root
