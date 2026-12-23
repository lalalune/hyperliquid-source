# RE-005 #3912 · TrailingStopOrder escaped contents

Action-wire, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base d49077e125380c56d84c2c8957ee3eca194747ad.
Static analysis only. The parent compared the writer but left the
escaped-string helper's internal references open.

## Reproduce

At repository root use Python 3.12.3, Capstone 5.0.7, pyelftools 0.33
and the parent locked offline driver and build.sh with rustc 1.95.0
(59807616e), ThinLTO, two CGUs and checked overflow. Reuse the two
ordinary outputs from asset-decimal or build them in fresh directories.

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$d/build.sh" work/i3912fresh
CARGO_TARGET_DIR=$PWD/work/i3912fresh/deps bash "$d/build.sh" work/i3912repeat
p=$d/escape-bindings
python3 -B "$p/replay.py" work/i3912fresh work/i3912repeat | diff -u "$p/offline.log" -
```

## Evidence

ELF VA calls at 0x46d43b2, 0x46d45f3, 0x46d466b and 0x46d47f6
(sz, pct key, pct value and present activationPx) all reach the FDE
[0x46708b0,0x4670ad8). The Rust caller selects 0x632e0. Both driver
objects contain identical escape bodies and relocation records.
The log retains full bytes, hashes, FDEs, destinations and object rows.
CIE and range/CFI match excluding the CIE distance and initial PC.

GOT slots 0x64e13d8 and 0x64e13e0 resolve by RELATIVE to 0x946dcc
and 0x946ecc. The Rust ESCAPE and HEX_DIGITS symbols match all 256
and 16 bytes. At 0x46708f3 the byte indexes ESCAPE. Zero continues
the run, 0x75 selects the six-byte lowercase Unicode form at 0x467095f,
and the other nonzero codes select two bytes at 0x46709b0. Thus slash
and high bytes stay in the run. Four table corruptions are rejected.
Both copies use memcpy GLOB_DAT at 0x64df508. Four E8 edges reach
0x43bd910 for runs, six bytes, two bytes and the tail respectively.

## Implementation and comparison

Both builds match 512/552 linked bytes raw. Applying just the six
GOTPCREL and four PLT32 signed displacements (four bytes each, addend
-4) from the objects to observed addresses reproduces all 552 bytes
on both sides. This checks placement given the measured destinations.
It does not independently derive linker layout. Associate the four
sites with existing node115-conc-w17-46708b0. No new byte credit or gate.

## Results and limitations

The ordinary driver reserve still spans 127 versus 142 bytes. Next
test whether the element sizes visible to ThinLTO explain that gap.
Dynamic libc resolution, writer identity and whole ELF remain open.
