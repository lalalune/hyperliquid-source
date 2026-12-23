# RE-001 #3906 · Deque collection for 112-, 120- and 224-byte map rows

Foundation, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9ffaa7d357. Can the Vec collectors reached from four
promotions be identified independently of their destructor layouts?

## Observations

ELF virtual addresses, ends exclusive. Each full .text FDE has one
direct incoming call in the E8/E9 scan, at promotion +0x2c. Three
promotions are compared [here](../RE-001-foundation-wide-promotion/).
The fourth serves [the 112-byte exchange insert](../RE-001-foundation-insert-2dc83f0/).

| Promotion | Vec::from_iter over VecDeque::IntoIter | Stride | Raw equal | Outside operands | LSDA |
|---|---|---:|---:|---:|---:|
| 0x23ad0f0 | 0x2359320..0x2359701 | 224 | 932/993 | 929/929 | 44 |
| 0x23a6b40 | 0x235d330..0x235d839 | 120 | 1239/1289 | 1237/1237 | 40 |
| 0x23afcc0 | 0x23650a0..0x236556b | 112 | 1177/1227 | 1175/1175 | 40 |
| 0x23a1720 | 0x23740b0..0x2374491 | 224 | 931/993 | 929/929 | 44 |

Four relocation-qualified matches, zero raw-identical or unmatched.
4,279/4,502 raw and 4,270/4,270 outside 58 fields. The 224-byte
cases share every destination and one compiled source extent.
[bodies.bin](bodies.bin) stores only three distinct bodies (3,509
bytes). No other .text FDE matches these bodies under these masks.
The CFI programs and 168 exception-table bytes agree exactly.

## What the cleanup establishes

The three-unit builds use (u64, (String, String, [u64; N])) with
N = 7, 8 or 21. These models reproduce the collector through the final
panic call but fail on both immediate destructors. For example,
the 224-byte model emits a 278-byte deque destructor and 146-byte
vector destructor where #115 has 333 and 211. The two shorter rows
emit 259 and 140 in both cases. An equal collector therefore leaves
the actual owners ambiguous.

Independent typed probes reproduce both destructors for each width
and their nested calls down to the sdallocx slot at 0x64df4a0.
[Records](census.json) retain the ten secondary bodies, relocation
operands, symbol names and the negative comparisons from each collector.

| Layout probe | Deque destructor | Vector destructor | Further helpers |
|---|---|---|---|
| [Value](../RE-001-foundation-wide-promotion/types.rs) | 0x24fc7a0 | 0x2301170 | inline frees |
| [Annotation](../RE-001-foundation-wide-promotion/types.rs) | 0x24f9a60 | 0x22f9da0 | 0x24b6040 and 0x230ac20 |
| [E104](../RE-010-i3919-exchange-begin-block-drops-wave2/probe/exch/src/lib.rs) | 0x24fee80 | 0x2300d00 | 0x24aaf80 and 0x2327d60 |

These destructor comparisons cover text and destinations only and
receive no new credit. Two equal object symbols for 0x2300d00 count
once. The results support the typed layouts at the cleanup sites.
No single build here joins these destructors to the qualified
collectors. Original type names, helper unwind sections, allocator
internals, other data, final link and whole-node identity remain open.
No gate change. Next test whether the E104 layout also reproduces
promotion 0x23afcc0.

## Checks and reproduction

[census.py](census.py) adapts the MIT [deque comparator](../RE-001-foundation-deque-collect/).
All masks are four-byte PLT32 or GOTPCREL operands with addend -4.
The checks bind relative GOT slots, the memcpy GLOB_DAT import, the
_Unwind_Resume JUMP_SLOT and direct calls. There are no vtable or
other data references in the collectors. The verifier rejects ±1-byte
extent changes, shifted bodies, all 36,016 one-bit changes and every
redirected operand even when the masked comparison still passes.

From the repository root on x86-64 Linux with CPUs 0–4, rustc 1.95.0,
Python 3.12.3 with assertions, Capstone 5.0.7 and pyelftools 0.33.
[build.sh](build.sh) uses the MIT ring-row probe and existing layout
models with the sysroot, overflow checks and ThinLTO. The two clean
builds must agree on all probe object hashes. No executable runs.

```sh
set -eu
p=research/work-items/RE-001-foundation-wide-collect
d=$(mktemp -d work/wide-collect.XXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" >"$d/offline.log"
cmp "$d/offline.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2359320 --stop-address=0x2359701 artifacts/node/115/hl-node
```

Use --write on the census command to regenerate the archive.
For initial registration stage the packet and run
`python3 -B "$p/register.py"`, then `make catalogue`.

Rebuilt with l1_map.rs at 59acb350b5, remapping the checkout root to
`.` for stable panic paths. The probe object hashes changed. All archived
function bytes, field offsets and destinations stayed identical. ThinLTO
local symbol suffixes can change with the object hashes.
