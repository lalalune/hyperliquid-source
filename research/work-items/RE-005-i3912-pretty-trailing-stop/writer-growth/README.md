# RE-005 #3912 · TrailingStopOrder buffer growth and failure routing

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base d65fb9e23a1dec0bc54aa7d9a475e464bde581d4.
Static only. The question is whether the actual writer and escape calls
can reach matching reserve, growth and error bodies in one Rust link.

## Reproduce

From root with Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc
1.95.0 (59807616e) and the parent's offline locked dependencies.
Reuse work/i3912fresh from escape-bindings or build it once as below.
No ELF execution. Use new output directories for the three links.

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$d/build.sh" work/i3912fresh
p=$d/writer-growth
bash "$p/build.sh" work/g3912sizes sizes
bash "$p/build.sh" work/g3912wide1 wide
bash "$p/build.sh" work/g3912wide2 wide
python3 -B "$p/replay.py" work/i3912fresh work/g3912sizes work/g3912wide1 work/g3912wide2 | diff -u "$p/offline.log" -
```

## Evidence

The full writer FDE at ELF VA 0x46d4190 has 27 direct calls to
0x43bd910. Its escape callee at 0x46708b0 contributes four more.
All three profiles bind these calls to one reserve instance per link.
The log includes call VAs, FDEs, raw bodies, hashes, RELA fields and
resolved edges. The five comparisons use the following complete FDEs.

| Start | Role | Raw equal | After relocation |
|---|---|---:|---:|
| 0x43bd910 | reserve | 132/142 | 142/142 |
| 0x43bd550 | finish_grow | 217/233 | 233/233 |
| 0x141e264 | handle_error | 13/21 | 21/21 |
| 0x141e280 | capacity_overflow | 18/29 | 29/29 |
| 0x141e251 | handle_alloc_error | 15/19 | 19/19 |

At 0x43bd91a zero element size and at 0x43bd92a addition carry reach
the zero-edi error edge. The minimum capacity is eight for byte elements,
four for other nonzero sizes through 1024 and one above. At 0x43bd974
a result tag of one takes the error branch before the pointer and capacity
stores. Both edges use slot 0x64df498. At 0x141e264 zero rdi selects
capacity overflow and nonzero selects allocation failure. The former
references the 17 bytes at 0x456d73 and the location at 0x63f3cf0.
Both links agree on "capacity overflow" and alloc/src/raw_vec/mod.rs
line 28 column 5, including the full rustc path. The latter swaps the
arguments before calling 0x5c827a0. These are allocation failures,
distinct from an ordinary returned serialization error.

## Implementation and comparison

build.sh retains the parent ordinary Rust driver and ThinLTO settings.
It roots Vec reserve function pointers only in transient copies. The
parent produced 127/206 bytes for reserve/grow. Adding () and [u8;1025]
gave 142/206. Adding a 32-aligned element gave 142/233 twice. This
demonstrates a sufficient range of types for these specializations.
Original application types remain unknown.

Each link has 395/444 raw equal bytes. Replay uses the actual 13 signed
four-byte object fields with addend -4 (one PLT32, ten GOTPCREL, two
PC32). It checks destinations separately and evaluates displacements
at observed layouts. CIE and range/CFI agree excluding CIE distance
and initial PC. Eleven single-bit corruptions per build cover guards,
call fields and error routing. No truncation or padding.

## Results and limitations

Associate the logged 31 sites with node115-coll-w12-43bd910 and its
growth edge with node115-w20-unattributed-b-43bd550. The three failure
bodies also have existing foundation records. No new byte credit or gate.
The final jemalloc, panic_fmt and Rust allocation handler destinations
agree with catalogue roles, but their bodies and downstream behavior
are outside this comparison. Next isolate the writer's pct opening
quote capacity load and spill placement. Its 2670 versus 2667 byte
discrepancy persists.
