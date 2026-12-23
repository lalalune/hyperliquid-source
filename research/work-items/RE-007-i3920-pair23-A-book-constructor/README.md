# RE-007 #3920 · How does an accepted deployment construct a 288-byte order book?

Component dex-registry. Related spot caller and orderbook comparison.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Rust source inputs at `979e2fa219541d989738686f494d3d5c00d0d557` were
unchanged at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`, the replay revision
for the repository comparator. Static ELF work plus tests of the new Rust
on the host. No captured program ran. No gate or registry edit.

## Reproduce

From the repository root with a fresh scratch directory, Rust 1.95.0
(59807616e, LLVM 22.1.2), x86_64-unknown-linux-gnu standard library, Bash,
Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33. Checked on Darwin arm64.
The script imports tools/byte_progress.py. It needs the repository FDE TSV
from `make fde-index`. [build.sh](build.sh) lists the exact rustc arguments.
Only the compiled host test harness is executed.

```bash
set -euo pipefail
p=research/work-items/RE-007-i3920-pair23-A-book-constructor
d=$(mktemp -d work/book3920.XXXXXX)
bash "$p/build.sh" "$d/a"
bash "$p/build.sh" "$d/b"
cmp "$d/a/linux/book.o" "$d/b/linux/book.o"
python3 -B "$p/verify.py" "$d/a" "$d/b" | diff -u "$p/offline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The first evidence run used the same Python command with `--save` to emit
the two candidate rows, object excerpt and comparison record. [tests.log](tests.log)
records both host runs. [offline.log](offline.log) contains the deterministic
comparison. [comparison.json](comparison.json) retains the target hex, raw
differences, exact relocations and targets, call bytes, FDE and LSDA records,
input digest and old, default and selected constructor hashes.

## Evidence

Original addresses are half-open ELF VAs. The verifier checks the FDE and
CIE pointers, extent and LSDA pointer against the target at each indexed FDE,
and disassembles each caller from its FDE start to the direct call.

* Perpetual registration calls the append helper at 0x38b4230 after the
  status 0x1a2 test. The helper calls [0x38cca40, 0x38ccc1d) at 0x3f10952
  and copies 0x120 bytes at 0x3f1097a onward. The accepted asset and price
  are returned at +8 and +16 at 0x446c1ba and passed in RSI and RDX at
  0x38b421b. The price word survived the nonzero check at 0x3c426f8. See
  [the registration vectors](../RE-007-i3920-dex-registration-commit/README.md)
  for the accepted and rejected scaled prices.
* The [spot guard](../RE-010-node115-dispatch-spot-pairs/README.md)
  calls 0x2c53850 at 0x2c56a27. A zero R12 branches away at 0x2c53bdb.
  The fallthrough moves it to RDX and calls [0x23e6390, 0x23e656d) at
  0x2c53c01. This path copies 0x120 bytes into the vector at +0x3ad8.
  This is a separate spot instantiation. The prior
  [registry inventory](../RE-007-node115-dex-registry-function-inventory/README.md)
  assigned it by similarity. Its caller and the
  [spot-side destructor](../RE-009-abci-spot-sides/README.md) support separate
  ownership review.
* Both bodies stage two 32-byte sides and a 56-byte index before the
  thread-local flag check. They write the index at +0, a second map at
  +0x38, empty slab at +0x80, sides at +0xa8, empty user map at +0xe8,
  RDX at +0x108, RSI at +0x110 and zero at +0x118. The key pair goes to
  +0x70 and FS[-0x450] increments. The slow path rejoins at +0x8b.
  The cleanup at +0x1ba handles the staged index then both sides.
  These field names follow the [book readers](../RE-006-book-readers-31f1170/README.md)
  and are inferences about these stores.

## Implementation and comparison

[book.rs](book.rs) uses the repository L1Map, an eight-field layout with
a nonzero accepted price, two IndexMaps and the owning Half projection
from [paired cleanup](../RE-001-core-adapters-38ed080/README.md).
The zero-sized hasher, concrete value and order types model empty storage.
The Rust precondition on price represents callers after admission. The
constructor does not reject a zero word itself. No claim about the wire
representation of missing trackers, live orders or zero prices.

The direct rustc build uses the release overflow checks, v0 mangling,
the allocator ABI projection in RE-001-node115-l1map-sampler and sources
from the existing src/node115-risk-spot-hold-reserve Cargo.lock and vendor
tree (indexmap 2.7.1, hashbrown 0.15.2, equivalent 1.0.3). There is no
new Cargo dependency resolution or link step for the target. The previous
[constructor projection](../RE-007-node115-m-dex-registry-a/README.md)
rebuilds byte for byte as its 476-byte negative result. With the new types
and default LLVM threshold the result is 466 bytes. Setting
`-Cllvm-args=-inline-cold-callsite-threshold=0` keeps the TLS slow helper
out of line and yields 477 bytes. This is a probe setting, with no claim
that the target used this exact build profile. A separate exploratory
Vec::push wrapper measured 113 bytes against the 114-byte helper at
0x3f10940 due to a direct grow call in place of the GOT call. The
comparison includes no append-wrapper credit.

| Constructor VA | Raw equal | Equal outside fields | Slow helper | Index cleanup | Sides cleanup |
|---|---:|---:|---|---|---|
| 0x38cca40 | 437/477 | 434/434 | 0x3f11000 | 0x38eea60 | 0x38ed080 |
| 0x23e6390 | 438/477 | 434/434 | 0x26a0430 | 0x242cc40 | 0x242d670 |

There are four PC32, four PLT32, one GOTPCREL and one GOTTPOFF field
per function, each four bytes. The only other changes allowed are the
three bytes of the register-preserving initial-exec to local-exec TLS
rewrite at +0x77, checked with the repository comparator. The verifier
checks the observed destinations separately, including the TLS displacement
from 0x2fb02bf and PT_TLS bounds. The two empty-map descriptors at 0x646f048
and 0x642edb0 have RELATIVE pointers to the same 16 all-ones bytes at
0x450150 and 24 zero bytes following the pointer. The unwind PLT entry
at 0x63f0a50 binds _Unwind_Resume. The panic GOT entry 0x64df4c0 resolves
to 0x1680cab. The FDE instruction streams agree with four extra terminal
DW_CFA_nop bytes in the object. CIE distance, initial PC, LSDA pointer
and record size are handled separately. Both 28-byte LSDAs agree exactly.

No target operand is placed into Rust code. For each constructor the
verifier rejects a single bit flipped at every byte, each omitted or
shifted relocation, shortened and extended bodies, 56 FDE changes and
28 LSDA changes. All 1,166 controls reject. The host tests cover argument
and storage isolation for this layout plus three imported L1Map checks.

## Results and limitations

Both constructors qualify outside the checked relocation fields. Neither
is raw equal. The 78-byte perpetual pair cleanup also agrees at all 62
fixed bytes. That helper is already registered. Its nested Half differs
(564 probe bytes vs 439 target). The spot side cleanup is 428 bytes.
The slow and index helpers have different probe sizes too (63 vs 83,
138 vs 180). The helper identities, payload layouts, personality functions
and whole-program placement are open.

[candidate.json](candidate.json) is proposed to replace the existing
extent-mismatch shard for 0x38cca40 upon review, preserving the prior
packet. [spot-candidate.json](spot-candidate.json) is separate for a
decision on the orderbook allocation. The two rows should never count
twice. No inventory denominator, milestone or integrated deployment claim.
Next compare the concrete spot and perpetual side destructors in the
same build as these callers and resolve the cold helper call targets.
