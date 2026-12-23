# RE-002 #11387 #3929 · Resolve the second Tokio send by its shorter cleanup

Foundation, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b6ce705072. Static comparison of ELF virtual addresses.
No probe or captured program executed.

## Result

[The 16-unit build](../RE-002-tokio-hyper-envelope/README.md) held
0x16f6460 because the call field at +600 selected a 142-byte cleanup.
At 17 library units the same probe retains the 618-byte send and now
selects the 101-byte cleanup. Both cleanup lengths exist in this build.
[compare_short.py](compare_short.py) follows the actual relocation symbol
to select one. Selecting by length alone would miss this distinction.

| FDE | Evidence | Raw equal | Fixed equal |
| --- | --- | ---: | ---: |
| 0x16f6460..0x16f66ca | Tokio chan::Tx::send | 586/618 | 586/586 |
| 0x16f1eb0..0x16f1f15 | Hyper Envelope cleanup | 73/101 | 69/69 |

The first row replaces one HSE3 comparison. The second is supporting
evidence only. Calls at 0x16d3186 and 0x16d3f26 reach this send.
Its block.rs Location at 0x6409380 agrees on line 361 and column 36.
The root matches the [other send](../RE-002-tokio-hyper-envelope/bodies.bin)
before linking. At 0x14e2080 the same section qualifies but calls
0x14d4620, whose 142 bytes reject this 101-byte helper. The two target
ranges and their direct callers are distinct. Each is counted once.
No assertion that both partitions reproduce both cleanups simultaneously.

The older candidate misses eight fixed bytes at +527..+535. Each positive
comparison masks eight four-byte object fields (PC32, PLT32 or GOTPCREL).
CFI matches after zero padding and LSDA bytes agree. Test every single
fixed-byte bit flip, field omission and a one-byte boundary shift.
[Records](records.json) retain the hashes, destinations, unwind bytes
and controls. [send.bin](send.bin) and [drop.bin](drop.bin) contain
unlinked compiler sections. Waker, allocator, panic, nested destructor
destinations, final placement and exact fork versions remain open.
No gate change. Next check the cleanup's own callees at 0x16d59e0
and 0x16f4580 against this same build.

## Reproduce

Use the compiler, tools, locked inputs and both output trees of
[the 16-unit comparison](../RE-002-tokio-hyper-envelope/README.md).
Only the stream library codegen unit count changes. Keep 16 driver units,
rustc 1.95.0, opt-level 3, overflow checks and ThinLTO. Both builds
repeat the selected rows and bytes in [offline.log](offline.log).

```sh
set -e
p=research/work-items/RE-002-envelope-short-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-002-tls-shutdown-conversion/build.sh
bash research/work-items/RE-002-tokio-hyper-envelope/build.sh
bash "$p/build.sh"
python3 "$p/compare_short.py" >work/tokio-envelope-115/short.log
diff -u "$p/offline.log" work/tokio-envelope-115/short.log
python3 "$p/register.py"
```
