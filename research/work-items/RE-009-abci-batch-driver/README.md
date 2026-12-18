# RE-009 #3923 · Owned vector drivers between batch collection and group preparation

Component abci, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 367470a24c. Which driver does each apply_block collector
invoke, and can a single build reproduce both specializations?
Two vendored dependency windows. No gate change.

## Evidence

Original linked ELF VAs, half-open extents. [census.json](census.json)
contains complete FDE records, call sites, raw instructions and bindings.

| Runner call | Collector | Driver | Bridge | Group callback | Nested call target |
|---|---|---|---|---|---|
| 0x548666b | 0x564b5f0 | 0x5b5b8f0..0x5b5bab7 | 0x5b38500 | 0x5618890 | 0x564bc00 |
| 0x5486507 | 0x564bab0 | 0x5b5bac0..0x5b5bc87 | 0x5b3a2d0 | 0x5618990 | 0x564b740 |

Each collector calls its driver via operand +0x60. Independently,
the [collector scan](../RE-009-abci-batch-collect/verify.py) starts
from the two group callbacks. Only one 1194-byte bridge calls each
callback and only one 455-byte driver calls each such bridge.
Both drivers take the address of input +24 and load the vector length
from +16. They zero the local length and compare capacity with the
drained count at +0x52. Equality passes. Below capacity requirement,
+0x120 loads the 47-byte assertion at 0x93ed0f and uses the Location
at 0x64bcb00 (rayon/src/vec.rs 197:9, ignoring path prefix and
crate version). The worker lookup falls back to the global registry
on a null pointer. The call at +0xae receives the saved consumer
and the slice length on the stack. The return path drops the drain,
then walks any remaining 32-byte groups at vector offset 8 and
releases the buffer if its capacity is nonzero.

## Implementation and comparison

The earlier collector probe exposed 70-byte forwarding functions.
[driver.rs](driver.rs) adapts its MIT code and the
[batch ownership model](../RE-009-node115-abci-hash-batch-identity/live/src/main.rs).
It saves the length with the mapped consumer before handing the
owned vector to with_producer. Taking the driver's function pointer
through black_box in the caller preserves its out-of-line ABI.
The two exported destructor addresses expose the input vector types.
These are compilation choices. Inner 112- and 144-byte payloads
model ownership and layout. Actual variants and callback implementations
remain open. The extern declarations are never invoked.

Two builds produce identical [unplaced bodies](bodies.bin) and records.
One algorithm has two separate STT_FUNCs. Each entry reaches its own
symbol, and from its +0xaf relocation reaches only its own preparation
callback. The object references differ solely at that field. Their
unplaced text is identical. A full equal-length FDE census finds just
the two addresses above. The entry-to-callback association is inferred
from the native routes and cannot be recovered from masked bytes alone.

Each comparison gives 387/455 raw and 375/375 outside twenty four-byte
RELA fields (PC32, PLT32 and GOTPCREL, all addends -4).
CFI and LSDA agree after personality binding to 0x5cad7b0.
Swapping bridges passes masking and fails replay against observed
destinations. Of 455 single-byte low-bit changes per body, 80 pass
masking and none pass placement. Replacing the function pointer call
with a direct call still gives 455-byte drivers and fails both comparisons.

The input cleanup at 0x5b0c670, producer cleanup at 0x5b17c70 and
iterator cleanup at 0x5b17860 qualify separately without further
credit. The thread-local accessor differs at 17 bytes. The drain
destructor is 455 versus 223 and the bridges are 1150 versus 1194.
This leaves helper identity and link layout open. Neither window
has a vtable operand. No whole-ELF or runtime claim.
Next isolate the two 1194-byte bridges and bind the mapper calls
at their +0x132 operands.

## Reproduce

Linux x86-64, Python 3.12 and repository dependencies. From the root
use the same locked offline node115-risk-spot-keyed-refresh build as
batch-collect. Rayon 1.10.0, rayon-core 1.12.1, tikv-jemallocator and
rustc 1.95.0 (LLVM 22.1.2), edition 2024, opt-level 3, checked overflow,
four CGUs, PIE, ThinLTO, staticlib with saved objects. No captured
binary or compiled probe runs. See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-batch-driver
rustfmt +1.95.0 --edition 2024 --check "$d/driver.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/driver28fresh.log
cmp "$d/offline.log" work/driver28fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5b5b8f0 --stop-address=0x5b5bc87 artifacts/node/115/hl-node
```

Register once on a base without these windows with
`bash "$d/register.sh"`, stage the packet and run `make catalogue`.
