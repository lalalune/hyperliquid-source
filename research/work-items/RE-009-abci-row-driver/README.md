# RE-009 #3923 · Parallel address drivers for exact-length row collection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 3efdaa43c990291ea94411f902fefb2a385214d2.
Three Rayon dependency windows allocated to abci through the
[list](../RE-009-abci-row-lists/README.md) and
[collector](../RE-009-abci-row-collect/README.md) paths. No gate change.

## Evidence

ELF VAs, half-open FDE extents. The last column is the worker selected
by the recursive bridge, not another driver call.

| Collector call | Driver extent | Bridge | Worker | Raw equal |
|---|---|---|---|---:|
| 0x564be56 | 0x5b3da10..0x5b3db54 | 0x5b355d0 | 0x59eeea0 | 284/324 |
| 0x564c006 | 0x5b3dc90..0x5b3ddd4 | 0x5b3a940 | 0x59edf90 | 285/324 |
| 0x564b996 | 0x5b3d790..0x5b3d8d4 | 0x5b37760 | 0x59ee210 | 284/324 |

The drivers load length twice from input +16, transfer a 24-byte consumer
to the stack, save the drain range and set the vector length to zero.
At +0x59 they compare capacity against the saved length. The panic path
binds the capacity assertion and rayon/src/vec.rs:197:9. Each uses the
worker registry if available and falls back to the global registry.
The call at +0xab passes length, the splitter state and a producer over
the input allocation to a distinct 1025-byte bridge. The drain cleanup
0x5b20d20 is called at +0xb9 and +0x113, followed by capacity-scaled
release for 20-byte elements if allocated. See the
[cleanup comparisons](../RE-009-abci-row-drain/README.md).

[The census](census.json) preserves the raw caller instructions, full
relocation tables and decoded destinations. Each bridge calls 0x4d53a50
and reducer 0x5adf9c0. Their decoded external operands agree except at
+0x31e, the worker call displacement. Each selected FDE has its own
incoming edge and outgoing destination. Swapping any two bridges evades
the relocation mask and fails the route-specific placement check.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12 and repository
analysis dependencies. The [build recipe](../RE-009-abci-row-lists/verify.py)
uses the locked vendored risk probe offline with Rayon 1.10.0 and
rayon-core 1.12.1. Rust 1.95.0, LLVM 22.1.2, edition 2024, opt-level 3,
overflow checks enabled, two codegen units, PIE, staticlib, save-temps,
ThinLTO. No captured execution.

```sh
d=research/work-items/RE-009-abci-row-driver
rustfmt +1.95.0 --edition 2024 --check "$d/driver.rs"
python3 -Bu "$d/verify.py" >work/row-driver.log
cmp work/row-driver.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Registration with the packet present uses `bash "$d/register.sh"`
followed by `make catalogue`.

## Implementation and comparison

The earlier collector probe yielded a 311-byte bridge with inline drain
cleanup. [driver.rs](driver.rs) hands the length and consumer together
to the vector producer using a length-first callback. The additional
range drain and release functions instantiate the same cleanup. This
is a probe of the compiled specialization. The source type names,
payload fields and original callback declaration remain unknown.

Two builds select [one 324-byte STT_FUNC](bodies.bin) via fast_collect's
object relocation at +0xab. Its only qualified FDE hits are above.
Zero raw-equal, 853/972 raw bytes equal, 828/828 outside 36 four-byte
PC32, PLT32 and GOTPCREL fields with addend -4. Placing the observed
destinations yields all bytes. CFI and LSDA agree with the personality
reference mapped to 0x5cad7b0. [The log](offline.log) covers 972 bit
flips, six bridge swaps and two negative builds. Declaring the consumer
first or widening keys to 24 bytes still produces a 324-byte candidate
and a 305-byte alternative. Neither qualifies.

The drain in this build qualifies independently. The 17-byte thread
local helper 0x5bbd780 does not. The object adds a GOTTPOFF value for
WORKER_THREAD_STATE to fs:0, while the target uses lea with -0x488.
Linker relaxation is plausible, unproved here. The callback probe
leaves the recursive helper at 649 versus 1025 bytes. No credit for
the helpers, TLS placement, registry, allocator, panic bodies, caller
or application semantics. Next compare the bridge's inline row
construction and key lookup before attempting worker closure.
