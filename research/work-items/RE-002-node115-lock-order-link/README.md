# RE-002 · Lock-order cleanup and conflict collection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [unlinked Rust comparison](../RE-001-node115-lock-order/) found six
complete functions. Its 679-byte pair hash was already exact. This
[replay](rebuild.py) links the other five from their original compiler
object sections. All 2,181 bytes now agree, up from 2,043 before placement.
Only these five are updated. The prior observer and reserve failures
remain outside the registry.

The cleanup's only field uses the unique sdallocx slot. The four
collectors each have nine PC-relative fields. Recheck the independent
observer and growth bodies, their edges to the pair hash, and the
observer's unique GOT slot. The other GOT entries are selected by
dynamic symbol name or the independently identified [allocation and
capacity callees](../RE-001-node115-held-lifecycle/). Resolve the
unwind stub by its jump through the imported _Unwind_Resume slot.
Every compiler symbol must agree with its role. The replay never
loads the old collector destination records.

There are 34 [previously placed reserve helpers](../RE-002-node115-sort-reverse-link/)
compatible with the compiler section. Choosing the closest by address
misplaces the call in 0x5b6f7f0 at 0x5bc1a60. The [report](linked-comparison.json)
keeps the alternative hashes and differing positions. The replay instead
checks the two closest other FDEs within 64 KiB having a decoded direct
branch to any of the 34 copies. Their destinations must agree. All five
measured FDEs are excluded from this step.

| Collector | Selected reserve |
|---|---|
| 0x153fc80 | 0x14cac50 |
| 0x2343b10 | 0x231e050 |
| 0x477d230 | 0x4787e90 |
| 0x5b6f7f0 | 0x5963a10 |

Each signed displacement uses the destination, RELA addend and field
VA. Each of 37 individual eight-byte shifts breaks the comparison.
The [unmasked output](linked-code.bin) includes no transplanted field
bytes. This locality heuristic was developed on this artifact. Neither
the observer's source nor generic lock behavior is proven by these matches.

## Offline replay

Use the original offline build instructions with Rust 1.95.0 and Python
with Capstone 5.0.7. Rust compiler material retains its
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT). The
captured executable and the compiler probes never run.

```sh
p=research/work-items/RE-002-node115-lock-order-link
python3 -B research/work-items/RE-001-node115-lock-order/rebuild.py work/registry-id/independent
python3 -B "$p/rebuild.py" work/registry-id/independent
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
