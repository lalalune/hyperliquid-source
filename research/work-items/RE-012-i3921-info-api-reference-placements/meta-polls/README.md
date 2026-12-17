# RE-012 · #3921 · Info API `meta` poll relocations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and test baseline `4042ce647b5776bb32eb359455b98955d732c890`.
All addresses are linked ELF VAs.

PR 11149 snapshot `aa3f809232a9bc21b84802f8733004e7b913e34c`
contains the identity experiment introduced in
`224d1a3020521d27d75dfd5ea79575ed3e97e55c` over
`043140db1f03cf49f10d462436a5f385ad28abb3`. Its ordinary Info API
modules are already represented on main. The experiment tries four length
error layouts at 0x297b760 with opaque collaborators. Only the address
was used as a lead. No PR code was built, copied or run.

## Evidence

The [parent comparison](../linked-comparison.json) leaves one operand open
in each of two Rust poll bodies. The probe takes those two window assignments
as hypotheses. It excludes both bodies from its direct call search and uses
no target displacement as a relocation input.

* Request name descriptor 3 at 0x643aa10 spells `meta`. Using the established
  request order, 0x600060[3] selects 0x297611a. The arm constructs the future
  at 0x297cbc0 and loads 0x6443270. The indirect call at 0x2973f3e uses
  slot +24, relocated to outer poll 0x297e5d0.
* At 0x297b777 the third input word is compared unsigned against 101.
  Lengths through 100 reach the lookup via 0x64e6a68. Larger lengths
  produce tag 0x158 and store the length at output +24. The lookup at
  0x446af70 returns a row pointer at +8 on success (tag 0x1a2), which
  0x297b7c4 forwards to the helper behind 0x64e5090 (0x2f18a60).
  The pointer interpretation follows the empty-name first-row load and
  the named scan's 0x510 stride. The PR's numeric index model misses this.
* Two decoded direct calls to 0x297b760 share FDE start 0x2a54310.
  Two calls to that wrapper share start 0x29b5660. This predicts the
  inner poll's PLT32 target. The sole relative poll relocation for
  0x2978cd0 with size 56, alignment 8 and indexed drop glue identifies
  vtable 0x6442ce0. This predicts the outer poll's PC32 target.
  Of six inner poll candidates with identical original Rust body hashes,
  only that table yields the outer bytes.

## Comparison

Apply signed little-endian S - 4 - P to each zero operand in memory.
P is the field VA. Compare each complete indexed extent without masks.

| Poll extent | Field offset | S | Raw before | Raw after |
| --- | --- | --- | --- | --- |
| 0x2978cd0..0x2978dc9 | 0x71 | 0x29b5660 | 246/249 | 249/249 |
| 0x297e5d0..0x297e83e | 0x86 | 0x6442ce0 | 618/622 | 622/622 |

Two raw matches, zero normalized-only, zero unmatched. [Offline log](offline.log)
contains selected GNU objdump instructions decoded from FDE starts, operand
bytes, body hashes and corruption results. Both shifted targets and both
one-bit mutations failed equality. [Independent tests](tests.log) recheck
the unchanged parent candidates and controls.

## Reproduce from the repository root

Use the authenticated ELF, Python 3.12 and GNU binutils 2.42. The probe
pins the parent comparison and checks its linked blob and individual hashes.
The index is transient. No native target execution is involved.

```sh
make index fde-index
p=research/work-items/RE-012-i3921-info-api-reference-placements/meta-polls
python3 "$p/probe.py"
# Expected refusal with exit 1
python3 -O "$p/probe.py"
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_info_api_i3921_reference_placements_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

These are reference placements for existing candidates. No new Rust build,
registry change, gate or additional coverage is claimed. FDEs delimit the
comparisons only. Helper implementation identity, drop behavior and HTTP
error serialization remain open. Next compare the 341-byte 0x297b760
body with a row-reference lookup and independently established error layout.
