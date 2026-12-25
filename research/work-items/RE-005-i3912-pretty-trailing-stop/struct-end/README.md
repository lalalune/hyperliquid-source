# RE-005 #3912 · Final object delimiter and depth underflow

Action-wire, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and source fd7a1462031a914540399eb9d74243eb02b142af.
Static ELF VAs. The parent linked a 323-byte struct end function.
Can a full matching instance be reached from a Rust action serializer?

## Evidence

The trailingStop writer stores one at serializer +32, passes rsp and
calls 0x4719120 at 0x46d481f. The next instruction clears eax. The
probe has the same sequence with a different serializer register at
writer +1372. Both calls reach complete 330-byte FDEs. In #115 the
range is [0x4719120,0x471926a). Nonzero compound byte zero or zero
byte one skips closing. For the ordinary 00 02 state in ../key-state,
depth zero branches at 0x471914a before decrement or output. The panic
slot 0x64df848 resolves to 0x1681e40 with the subtraction overflow text.

On positive depth, decrement precedes the has_value test. With the
caller's one, LF is stored at 0x4719179. Depth one goes directly to
the capacity check at 0x47191eb. For greater depths with zero indent
length, 0x471920f repeats the length store then checks capacity.
Otherwise memcpy via rbp uses GLOB_DAT 0x64df508 once per remaining
level. The closing brace store is at 0x47191f4. Three reserve sites
reach 0x43bd910 for indentation, brace and LF respectively. These
inferences assume valid Vec storage and normally returning writes.

## Implementation and comparison

build.sh uses a temporary copy of the parent's pretty serde_json
profile and the same Rust driver without taking the address of end.
It restores the unconditional indent loop inside has_value, uses one
codegen unit and disables LTO for the driver. These choices suffice
for the callee. They reduce the writer to 1740 bytes and do not
establish original settings. The two builds agree on object, RELA
and linked callee. The log preserves raw bytes, FDEs and references.
309/330 linked bytes match raw. Placing three PLT32, two GOTPCREL
and one PC32 fields at observed addresses reproduces 330/330 on
both sides, signed disp32 with addend -4 only. Unwind records agree
excluding CIE distance and PC. Panic paths differ in path hash and
line (2032 versus 2048, column 9). No independent linker layout,
nested reserve or panic identity, whole ELF or gate claim.

## Reproduce

From root with the parent locked offline dependencies, rustc 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Reuse work/i3912fresh
from ../asset-decimal or run the first build once. No ELF execution.

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$d/build.sh" work/i3912fresh
q=$d/struct-end
bash "$q/build.sh" work/struct3912a
bash "$q/build.sh" work/struct3912b
PYTHONPATH=work/esc-libs python3 -B "$q/replay.py" work/struct3912a work/struct3912b | diff -u "$q/offline.log" -
```

Thirteen one-bit edits including all six reference fields were rejected.
Associate caller 0x46d481f with node115-rmp-json-w13-4719120. No
duplicate byte credit. Next isolate which write calls became outlined
in the single-unit build before attempting a simultaneous writer match.
