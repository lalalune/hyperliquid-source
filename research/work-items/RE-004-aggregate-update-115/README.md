# RE-004 #3908 · Quantity and aggregate update at 0x4483500

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline af2f3f58c4. One selected assets window. Identity stays open.

The [quantity notification study](../RE-004-node115-quantity-notification/README.md)
established the keyed operation up to a possible diagnostic. Can Rust
reproduce the complete body, including the continuations if alerts return?

## Reproduce

From the repository root on x86-64 Linux run

```sh
p=research/work-items/RE-004-aggregate-update-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4207031 --stop-address=0x4207066 "$elf"
objdump -d -Mintel --start-address=0x4483500 --stop-address=0x4483860 "$elf"
objdump -d -Mintel --start-address=0x47172c0 --stop-address=0x4717433 "$elf"
objdump -d -Mintel --start-address=0x45927a0 --stop-address=0x4592977 "$elf"
readelf -rW "$elf" | grep -E '648ba68|648bb70|6493b48|64e4ea8|64df620'
```

[replay.sh](replay.sh) builds the existing locked schedule-request
dependencies offline for IndexMap 2.10.0, then compiles [update.rs](update.rs)
with rustc 1.95.0, LLVM 22.1.2, optimization level 3, overflow checks and
one codegen unit. Only the independent tests execute. The comparison uses
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. It reuses the
[genesis packet's](../RE-004-genesis-existing-115/verify.py) operand checker
and the [quote packet's](../RE-004-quote-enable-115/census.py) placement
and FDE readers. [offline.log](offline.log) is stdout of the initial
`bash "$p/replay.sh" --write` including the source and lockfile hashes.
Cargo warned about lifetime syntax and a bench cfg in dependencies.

## Evidence

Addresses are ELF VAs. For these text bodies subtract 0x1000 for file
offsets. [records.json](records.json) includes the target hex, frames,
RELA records, raw differences and destinations. [bodies.bin](bodies.bin)
holds the unlinked Rust update. FDE 0xebc8f8 covers [0x4483500,0x4483860).
One confirmed direct caller is 0x4207061 in [0x4206f70,0x4207104).
It passes the context and a 20-byte address with key in RDX and new
quantity in RCX.

* At 0x4483519 the outer lookup calls 0x4717860. A miss, zero rows,
  absent key or unchanged quantity bypasses both writes. A singleton
  compares +0x40 directly. For multiple rows the hash at 0x47172c0
  uses words +0x38 and +0x40 and the key. The search at 0x3ed2d10
  returns a presence bit and index. The unsigned bounds check at
  0x4483581 precedes the base pointer test. Its panic slot 0x64df620
  resolves to 0x1680cbf with indexmap/src/map.rs line 820 column 30.
  The row stride is 72. See the separate
  [nested map comparison](../RE-002-node115-indexmap-nested-link/README.md).
* The cost blocks at 0x44835ac and 0x4483696 select opposite sides at
  +8 and +16 according to whether the quantity is positive. The budget
  at +24 or +32 must be in 1 through the corresponding side. With
  magnitude a, the product p of a and word +0 must fit through
  0x7ffffffffffffffe. A qualifying path computes the floor of side
  divided by budget, times (budget minus twice a). A borrow in either
  subtraction, overflow or a product above that same limit leaves the
  opposite side as the base. Otherwise the candidate is capped at side
  minus twice p, then raised to at least the base. The final unsigned
  division uses the 32-bit divisor at +48.
* At 0x44837d2 and 0x448380b the size alert receives kind zero and
  0x648bb70 (impl_sz.rs line 9). If it returns, doubling the magnitude
  of i64::MIN yields u64::MAX. Only a zero multiplier admits this
  magnitude past the product guard. Even with a maximum budget the
  remaining budget then equals zero.
* The store to +40 at 0x4483692 occurs between the two costs. The
  aggregate at user +72 adds the new cost first. Carry reaches
  0x44837a5 and a returning alert saturates the sum before subtracting
  the old cost. Borrow reaches 0x448376c and a returning alert selects
  zero. Both use 0x648ba68 (impl_ntl.rs line 26). All four calls use
  0x64e4ea8 pointing to 0x4524e40. The aggregate store is at 0x448377e.
  For example a total of u64::MAX minus 59, old cost 100 and new cost
  60 produces u64::MAX minus 100 after a returning alert.

## Implementation and comparison

The default build emitted 927 bytes with split subtraction branches.
LLVM's `-jump-is-expensive` produced the paired borrow flags and OR at
0x448364f and 0x4483728. This is a reproducible code generation choice.
The node's actual compiler settings remain unknown.

Both builds agree on 818/864 raw bytes and all 812 bytes outside thirteen
four-byte RELA fields. [check.py](check.py) checks complete symbol sizes,
operand positions, kinds, symbol roles, addends and the target calls
and descriptors. Placing each PLT32, PC32 and GOTPCREL operand as
S+A-P using the listed entry, descriptor or slot VA reproduces all 864
bytes. No other indexed .text FDE matches under these masks. The CIE
and FDE program after the pointer fields match and no LSDA is present.
The checker rejects each single-byte mutation and every one-byte
destination shift separately. Six tests cover layout, key width, misses,
signed minimum, product caps, doubled subtraction, division, saturation
thresholds and write order on simulated unwind.

Following the compiled call symbols in the same object gives 367/371
raw bytes at [0x47172c0,0x4717433) with one placed call, then 471/471
raw at [0x45927a0,0x4592977). The latter also matches 0x5ce4d10.
The called address is fixed by the 0x471733b operand. Both helper
frames agree. Both helpers already have foundation registrations.
This packet adds no helper or twin credit.

## Limits

The field names, unique keys, valid borrowed row storage and nonzero
divisor are modelling assumptions. Only the update and the two hash
bodies are qualified. The outer map is a lookup boundary. The inner
search uses a linear predicate for valid rows. Alert effects, panic
internals, native storage ownership, other callers, malformed inputs,
descriptor content equality with the Rust source, complete dependency
versions and whole-component identity remain open. No captured execution
or assertion that the diagnostics actually return. Next compare the
outer lookup and inner search in one build with the full nested map.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads `l1/src/qtys/impl_ntl.rs:26:1` (aggregate add/sub alert, operands +623 and +680) and
`l1/src/qtys/impl_sz.rs:9:1` (doubling alert, +725 and +782) in 0x4483500; both are macro invocation sites. The harness
had both alert calls in `update.rs`. They now come from `overflow_alert!` invocations at those lines and columns
(`[path]` modules under `l1/src/qtys/`; names provisional); the arithmetic stays at the call sites, and `replay.sh` passes
`--remap-path-prefix PACKET/l1=l1`. In the built object the four operands resolve to the same files, lines and columns as
in node 115. bodies.bin is unchanged (818 / 864 raw equal as before); records.json changed only in symbol names.
Still different: operand +845 is `indexmap/src/map.rs:820:30` in node 115 (the IndexMap index bounds check) but
`update.rs:100:25` in this harness, which models that index inline. This is a dependency Location, not first-party.
