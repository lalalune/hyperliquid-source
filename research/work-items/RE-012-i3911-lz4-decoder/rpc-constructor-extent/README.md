# RE-012 #3911 Does the RPC LZ4 constructor need four extra unwind bytes?

Transport on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source base 8464a0688ccb0d954823b18c2a46e689f1bab76f.

## Reproduce

Prepare the two [isolated dispatch builds](../rpc-error-dispatch/README.md)
for the negative comparison. Use Python 3.12.3, pyelftools 0.32 and
rustc 1.95.0. The [parent build](../build.sh) uses the sibling
RE-012-i3911-lz4-error-and-limited-display Cargo.lock and Rust source,
ThinLTO, overflow checks and emitted relocations. The initial offline
build lacked lz4_flex. Prime the locked cache from the official registry
if needed. Run from project root with a fresh output path.

```sh
p=research/work-items/RE-012-i3911-lz4-decoder
q=$p/rpc-constructor-extent
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-012-i3911-lz4-error-and-limited-display/Cargo.toml
JEMALLOC_SYS_WITH_LG_VADDR=57 bash "$p/build.sh" work/quad3911b
PYTHONPATH=work/lzproof/py python3 -B "$q/check.py" work/quad3911b >work/extent3911out
cmp work/extent3911out "$q/offline.log"
```

## Evidence

Change types: non-ui

Proof of change: The [isolated probe](../rpc-error-unwind/README.md)
still emits a 44-byte constructor FDE. Both decoder configurations
instead emit 40 bytes, exactly the extent at ELF VA 0x12c7b1c.
No truncation, padding or masks. Follow PLT32 relocations from decoder
0x477f8c0 +1804 through From 0x4775f10 +31 to 0x4775d40, using the
addresses of displacement fields. Triple links use section-relative
addends, quad uses named functions. Resolve both to actual symbols and
check the linked displacements. This distinguishes the constructor
from other anyhow instantiations in the same binary.

Test results: [offline.log](offline.log) records both builds per variant.
Same-variant ELF hashes agree. Each row gives equal bytes before placement
and after placement over the entire extent.

| ELF VA | triple raw | quad raw | placed | FDE triple raw | FDE quad raw | FDE placed |
|---|---:|---:|---:|---:|---:|---:|
| 0x477f8c0 | 2475 | 2479 | 2658/2658 | 74 | 73 | 84/84 |
| 0x4775f10 | 37 | 37 | 43/43 | 33 | 33 | 40/40 |
| 0x4775d40 | 154 | 154 | 176/176 | 29 | 29 | 40/40 |

Place the 46, 2 and 6 emitted code fields at the established destinations
in the parent records and dispatch replay. Place FDE CIE distances,
initial PCs and both LSDA references. The two tables agree raw (68 and
25 bytes). From uses a direct 24-byte CIE match. The others share the
32-byte CIE at 0x103d604 after placing its indirect personality reference
through 0x64efa28 to 0x5cad7b0. Every single low-bit flip in each placed
body and both LSDA-bearing FDEs breaks equality. Static only.
make verify passed. make catalogue-check reported the same stale
research/catalogue/byte-coverage.json as before the first increment.

## Limits

Review the complete 40-byte FDE at 0x12c7b1c for registration. The other
records overlap prior packets. Count no additional text. Layout is given,
and fields outside the two verified chain edges reuse prior bindings.
The result does not determine the original compiler partition, resolve
the five transport code extent mismatches or pass an identity gate.
Next compare the RPC poll's decoder return handling to the same link.
