# RE-001 #3929 · BOLE position and equity checks

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses, exclusive ends. Source snapshot 5b75fa47b9.
Can the same exchange routine account for the 0x11 test in the
[withdrawal retry loop](../RE-001-node115-bole-three-attempt-selection/)
and the write-off in [SetBole](../RE-010-node115-set-bole-adl/)?

## Observations

The only RELATIVE slot pointing at [0x36945b0,0x369491c) is 0x64e7838.
Scanning .text for RIP-relative FF 15 and FF 25 references to this slot
and 0x64e7830 gives nine paired callers. [check.py](check.py) decodes
each full containing FDE and checks the two calls, return tag and
conditional branch. Each has an earlier call site for equity in address
order. This is not a dominance test. [windows.json](windows.json)
retains their body digests, site VAs, post-call instructions and
Location references. Eight load l1/src/bole/user_state.rs line 239
column 44. The write-off lacks this Location and passes 1 in both R8D and R9D.

| Caller | Bytes | Equity | Guard | Test for 17 |
| --- | ---: | --- | --- | --- |
| 0x2bb52a0 | 5686 | 0x2bb57be | 0x2bb644f | 0x2bb645c |
| 0x2bb7270 | 9763 | 0x2bb885a | 0x2bb8ca3 | 0x2bb8cab |
| 0x2bb98a0 | 2133 | 0x2bb99e4 | 0x2bba023 | 0x2bba02d |
| 0x2c62820 | 8258 | 0x2c63d85 | 0x2c6426d | 0x2c64279 |
| 0x369be70 | 3476 | 0x369c2a3 | 0x369cabe | 0x369cac4 |
| 0x548ebd0 | 2132 | 0x548ed0b | 0x548f323 | 0x548f32d |
| 0x5491190 | 4772 | 0x549175d | 0x5491cd9 | 0x5491ce3 |
| 0x55defd0 | 9978 | 0x55e099f | 0x55e0e74 | 0x55e0e80 |
| 0x55e16d0 | 8338 | 0x55e2c75 | 0x55e316d | 0x55e3179 |

For each pair the verifier finds a direct control-flow path from the
equity return to the guard. It checks the tag test and the copy of
output +8 through a saved stack word to RDX, accounting for stack
adjustments. For example, 0x2bb589a reads +0x190, 0x2bb58a2 saves
to +0x2f0 and 0x2bb6439 reads +0x2f8 after RSP falls by eight.
Each flow record names all three sites. The last caller-log column
counts instructions along one path with calls treated as fallthrough.
Explicit overlapping RSP-relative writes are excluded between save
and reload. Aliases, exceptional edges, path feasibility and other
paths remain open.

Within the guard, the stack argument selects a reserve. R8B inverted
indexes the pair of 32-byte sides, reading the index at +0x58 or +0x78.
RSI and then RDI supply a map, RCX the key. Each lookup accepts a tree
or a ring with 40-byte entries. A miss contributes zero. At 0x36946df
and 0x369484d the chosen 16-byte leg supplies shares at +8. Both
products use unsigned wide division by 10^14. When R8B is set a
remainder rounds up. The high quotient check yields 3. The check
for zero input and nonzero result would yield 2, unreachable under
this arithmetic.

At 0x36948cd..0x36948e3 clear R9B requires the first amount <= the
second. Set R9B requires the first >= the second. Either admits equality.
Failure returns 16 before another equity call. At 0x36948ef the guard
calls 0x36a0040 through 0x64e7830, forwards its error byte or compares
the returned word at +8 with the saved RDX. Less than RDX gives 16,
otherwise 17. Thus 17 indicates acceptance of this inner check.
[guard.rs](guard.rs) interprets the amounts as before and after, R8B
as borrow and RDX as previous equity using the
[withdrawal](../RE-010-node115-backstop-withdrawal/) and write-off
paths. Original types, unused tags and all upstream arguments remain
inferred.

## Implementation and controls

Two clean rustc 1.95.0 builds agree on six probe objects and the
separate equity control. The [build](build.sh) reuses the MIT
[minimum-leg model](../RE-010-node115-exchange-three-bodies/leg.rs)
and [report counter](../RE-010-node115-exchange-utilization/report.rs).
The reserve projection uses the first sixteen words. Error tag zero
bounds a layout experiment so `Result<(), Error>` uses 17 for success.
[reserve.rs](reserve.rs) returns a 16-byte tagged projection, tightening
the earlier indirect result model at this caller. No executable is run.

* The guard matches 858/876 bytes raw, 856/856 outside five four-byte
  fields with addend -4. The two PLT32 relocations at +0xd0 and +0x252
  name the same VecDeque search at 0x455b7b0, raw equal for all 284
  bytes. GOTPCREL +0x159 and +0x2c7 resolve through 0x64dfaf8 to
  0x63efec0. GOTPCREL +0x341 names the rebuilt equity symbol.
  The 24-byte CIE agrees and the 76-byte FDE agrees after setting
  its CIE distance and PC-relative start. There is no LSDA.
* Equity matches 401/441 raw and 401/401 outside ten fields. Its
  overflow site references 0x6487478 (l1/src/qtys/impl_wei.rs, 6, 1)
  and uses 0x64e4ea8 to reach 0x4524e40. The local source Location
  differs and reporting is contracted. The separate control without
  forced inner inlining and without the paired conversion differs at
  30 bytes. Keeping forced inlining alone also matched in exploration.
* [Offline results](offline.log) include one low-bit change at each
  of 876 guard bytes, five symbol changes, three slot changes and
  both one-byte extent errors. Reversing direction, refusing equal
  equity, always rounding down, and even writing the same final
  comparison with operands reversed all fail. The last is a code
  generation control. [Object bytes](bodies.bin) stay unplaced.
  Placement uses observed destinations. No claim of independent
  link layout, reporting identity or recursive dependency closure.

## Provisional inventory

[owners.py](owners.py) overlays the [row](../RE-001-node115-l1-ust-row/)
and guard comparisons on the indicated snapshot and repeats the
[eight-component walk](../RE-001-node115-l1-size-readers/). It uses
the nine paired callers as additional open exchange roots. All nine
were unresolved in the earlier walk. The proposed allocation follows
the joint position and reserve checks plus the BOLE Location or the
SetBole write-off. It is an inference about the operation. The shared
Location alone would put eight in l1-shared, and the callers also reach
risk, quantity and dispatch code. Holding all nine out would leave
894 exchange members with seven open.

The nine full caller digests differ and span 54,536 bytes. In particular
the 2,133 and 2,132 byte callers have different extents despite similar
tag sequences. Count each physical start once. No common source or
separate comparison credit for apparent twins is assumed. The search,
equity and division are already registered. Only the guard is newly
registered. No vtable is referenced by its five fields. Calls through
registers and other data paths may add callers.

[delta.tsv](delta.tsv) updates two starts and adds twenty to the row
inventory, including eleven registrations from main. [inventory.log](inventory.log)
pins the emitted member list and residuals. The walk's new/removed
line compares with its older tracker baseline. Counts include failed
comparisons in the compared column.

| Component | Members | Compared | Failed | Open |
| --- | ---: | ---: | ---: | ---: |
| action-wire | 4165 | 4154 | 1 | 11 |
| action-dispatch | 717 | 666 | 0 | 51 |
| exchange | 903 | 887 | 3 | 16 |
| orderbook | 1316 | 1310 | 28 | 6 |
| risk | 906 | 901 | 25 | 5 |
| assets | 831 | 823 | 4 | 8 |
| fees | 422 | 422 | 6 | 0 |
| vaults | 260 | 260 | 0 | 0 |
| Union | 9520 | 9423 | 67 | 97 |

2,465 raw, 6,891 relocation-qualified only, 13 aligned differences
and 54 unequal extents. Another 2,829 unresolved starts including
vendor paths can change the allocation. No gate change. Next compare
the paired reserve mutations in 0x2bb98a0 and 0x548ebd0.

## Replay

From the checkout root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0. Use unused work paths.
The graph needs the snapshot in local Git history.

```sh
set -eu
p=research/work-items/RE-001-node115-l1-bole-delta
mkdir -p work/bole82/live
bash "$p/build.sh" work/bole82/a
bash "$p/build.sh" work/bole82/b
python3 "$p/check.py" work/bole82/a work/bole82/b >work/bole82/check.log
cmp "$p/offline.log" work/bole82/check.log
python3 "$p/owners.py" --export work/bole82/live >work/bole82/inventory.log
cmp "$p/inventory.log" work/bole82/inventory.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```

Append --register to the check.py command for registration followed
by make catalogue.
