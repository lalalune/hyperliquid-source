# RE-012 #3927 | Which startup integer error wins at 0x595bbe2?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Static analysis and independent Rust compilation only.

## Evidence

The mapper at 0x595b520 sends AL through EDI to 0x4ece7b0 at +0x648.
At +0x5fc empty input sets zero. In the long loop a bad digit sets one
at +0x643 and carry from addition sets two at +0x63f. Multiplication
overflow has a separate path. The MUL at +0x61c sets OF. The next
MOVZX loads the pending byte without changing flags. JO at +0x624
goes to 0x595bbe2 where ADD DL,0xd0 subtracts ASCII zero modulo 256.
XOR clears EAX. CMP DL,10 sets carry for digits, then ADC AL,1 gives
two for a digit and one otherwise. Both join at +0x645.

Thus when the prefix is 1844674407370955162, multiplying by ten
already exceeds u64::MAX. A following '0' gives PosOverflow, but 'x'
gives InvalidDigit. The verifier checks the instruction sequence and
evaluates that formula for all 256 bytes. This is a static inference,
with 10 digit cases and 246 other cases. The table also has NegOverflow
and Zero entries. Neither tag is produced by the reviewed unsigned exits.

The conversion saves the tag in EBX across Backtrace capture. At
0x4ece41a the constructor stores DIL at stack+56. The 16-byte copy at
0x4ece43d puts that lane at allocation+48, leaving the tag at +56.
The borrowed accessor at 0x4ecdc70 returns this address and the
0x649dec8 Error table. The [joint comparison](../joint/README.md)
checks that route through both constructors and all outer slots.
This replay requires the same graph, including the boxed TypeId mismatch.

| Method | FDE start | Length | Raw | Outside RELA | Placed |
| --- | --- | ---: | ---: | ---: | ---: |
| ParseIntError Debug | 0x4e18810 | 177 | 153 | 153 | 177 |
| IntErrorKind reference Debug | 0x5615b10 | 47 | 39 | 39 | 47 |
| ParseIntError Display | 0x1688270 | 40 | 28 | 28 | 40 |

The first and last symbols are reached through +24 and +32 of that
Error table. The first passes the 0x649cf58 table to DebugStruct::field,
whose +24 method reference in that table selects the second body.
Names use 0x92b450 lengths and signed offsets relative to 0x92b478.
Messages use 0x479390 lengths and absolute pointers at 0x6408150.
The verifier checks all five pairs against object data. It follows
the two imported closing literals into the core object by exact symbol.

## Implementation and comparison

This extends the existing [formatter](../../RE-002-node115-std-formatters-link/README.md)
and [kind](../../RE-002-node115-dep-rust-core-num-proof/README.md) comparisons
to the complete startup probe build. Its unchanged driver emits a relative
Display switch with 17 differing bytes outside relocation fields. Retaining
the integer error alone as a dynamic Error and formatting it in the driver
produces the target absolute switch in this build. This is a reproduction
parameter. The original retention conditions are unknown.

Three distinct existing FDEs, zero raw-equal, three relocation-qualified.
Placement uses symbol or GOT slot minus field VA minus four for all 11
PC32/GOTPCREL fields. Decoded CFI is checked throughout. [records.json](records.json)
retains both bodies per comparison, unwind records, fields, names, strings,
the rejected relative body and the overflow cases. [offline.log](offline.log)
records the repeat and mutation checks. No registry or gate change.
The dynamic writer, other Error methods, wrapper identity and unequal
parent extents remain open. Next compare the borrowed and boxed dispatch
paths through the inner +48 source slot.

## Reproduce

From root, Linux x86-64, Rust and Cargo 1.95.0, LLVM 22.1.2,
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7. Uses the prior joint
packet (graph SHA-256 4de113443a7cb72e59355c50552c5879353b8e59d92eebb0bba6554e42d470dc)
and its unchanged locked dependencies. Fresh paths, linker=true. No
captured or probe execution. Add --write to regenerate the JSON.

```sh
p=research/work-items/RE-012-node115-startup-end-height-rebuild
for i in A B; do
    bash "$p/joint/build.sh" "work/clean28$i"
    bash "$p/diagnostics/build.sh" "work/clean28$i" "work/k28$i"
done
python3 -B "$p/diagnostics/diagnostics.py" work/k28A work/k28B --control work/clean28A/joint
(cd "$p/diagnostics" && sha256sum -c MANIFEST.sha256)
```
