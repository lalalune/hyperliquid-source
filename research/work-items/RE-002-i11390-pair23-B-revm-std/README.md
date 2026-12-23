# RE-002 #11390 B · Which std specializations initialize the account cache?

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, rust-std dependency, EVM caller. Frozen input
`979e2fa219541d989738686f494d3d5c00d0d557`. Rechecked at
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. Registry, generated
coverage, previous candidate bodies, caller tables and allocator shim were
identical. The latter revision adds JSON validation in tools/byte_progress.py.
The comparison function is unchanged. MIT probe, no captured code execution.

## Evidence

[offline.log](offline.log) and [records.json](records.json) compare the
complete, unplaced Rust object symbols against the corresponding ELF VAs.
The old rows come from RE-002-i3929-harness-same-extent-wave2. The new
build uses a single instantiation of the actual public types. Its two
codegen units reproduce the target key copy order.

| Target FDE, exclusive end | Model | Raw equal before → after | Equal outside fields before → after | LSDA equal |
| --- | --- | ---: | ---: | ---: |
| 0x29aef60..0x29af25e | std Entry<Address, DbAccount>::or_default | 691 → 706 / 766 | 691 → 706 / 706 | 36 / 36 |
| 0x22f3160..0x22f3377 | Once::call_once_force closure for default Bytecode | 446 → 454 / 535 | 443 → 451 / 471 | 48 / 48 |

[candidate.json](candidate.json) proposes **replacing** the existing
`node115-i3929-hse2-29aef60` record. Retain its ID and allocation.
No extra extent, no claim of linked equality, no registry or gate change.
The other model stays partial. At +0xec..+0x105 it clears a vector and
stores it at rsp+0x40 before zeroing rsp+0x70 and rsp+0x9c. The target
does the last two stores first. Twenty byte differences remain. The
cleanup loads at +0x1c5 now agree. No reordering is masked.

The model checks real public layouts in [layout.rs](layout.rs). In
revm-database 41.0.0, in_memory_db.rs, CacheDB::commit_account uses
accounts.entry(address).or_default() in both the self-destruct and
ordinary update paths. In the target the FDE 0x2950340..0x2951481 calls
the entry helper at 0x295088e and 0x2950bdb. The first path stores zero
at result+0x80 (0x29508e2). The second compares the state at that same
offset with 2 (0x2950ca0) and writes it at 0x2950d02. The helper copies
a 20-byte key, uses a 160-byte bucket stride (5 × 32 at 0x29af0ff),
returns the bucket end minus 136, and writes state 3 at the end minus
8. These agree with the 136-byte public DbAccount and its state offset.
This supports a REVM account update role for the caller. Its previous
`crate:keccak_asm` owner was inferred solely from its caller. The full
caller remains uncompiled and its exact source remains uncertain.

The entry's cold call at 0x29af1fb reaches 0x22f39c5, passing the same
static slot as its fast path (0x64e6c78 → 0x64fdfc0). At 0x22f39ee
the code loads table 0x642d5a0 with header 0,8,8. The call through
0x64df9f0 reaches 0x5c87d50. The table's R_X86_64_RELATIVE addends at
+24 and +32 are 0x22f9380 and 0x22f3160. The former calls the latter
at 0x22f938b. The closure uses the STOP byte at 0x4376fd, the Bytes
static table 0x642cd68 and the same 32 bytes at 0x4585a0 as the entry.
Its object names the drop of ArcInner<revm_bytecode::bytecode::BytecodeInner>
at +517, reaching 0x2312bb0. These facts connect the two partials and
support Bytecode::default_ref from revm-bytecode 41.0.0 bytecode/mod.rs.
The earlier RE-002-node115-revm-bytecode-default candidates addressed
three other copies. Several crate versions could have this layout.

Only four-byte R_X86_64_PC32, PLT32, GOTPCREL and TPOFF32 fields from
the object relocation sections are excluded. All 31 offsets, addends,
symbols and target referents are in records.json. The SHUFPD PC32 at
entry +581 has addend −5. Both TLS displacements are −1400. The replay
checks those operands, 18 RELATIVE addends, eight decoded edges, state
accesses, raw FDE starts and lengths, LSDA bytes, constant bytes, empty
table and the comparison using tools/byte_progress.compare. Each of
1,301 single-byte target mutations must change the measured result or
violate an operand check, including mutations of already unequal bytes.
All 84 LSDA mutations fail equality. Destination identities are still
inferences. No new linked helper, TLS layout, full unwind, downstream
vtable, crate version, behavior or whole-ELF claim.

## Reproduce

Repository root with the verified #115 FDE index, macOS arm64,
Python 3.12.14, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0
59807616e, LLVM 22.1.2, Cargo 1.95.0, x86_64-unknown-linux-gnu target,
and the locked crate cache. GNU objdump 2.47.20260726 for inspection.
The manifest builds the layout assertions and dependencies. The separate
entry.rs driver passes the real public method pointer to black_box.
build.sh uses the existing jem_abi allocation shim, SHA-256
`bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789`,
and disables linking with -Clinker=true. It does not rebuild jemalloc.
The first offline resolution with alloy-eip7928 0.4.13 failed on private
CodeChange fields. The committed lock pins 0.4.5, also used in Wave 3's
REVM 41 harness. The probe graph is solely for this comparison.

```sh
set -eu
p=research/work-items/RE-002-i11390-pair23-B-revm-std
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
o=$(mktemp -d work/revm-std.XXXXXXXX)
bash "$p/build.sh" "$o/build"
python3 -B "$p/replay.py" "$o/build/objects" "$o/check" >"$o/offline.log"
for f in records.json bodies.bin candidate.json; do cmp "$o/check/$f" "$p/$f"; done
cmp "$o/offline.log" "$p/offline.log"
git show 979e2fa219541d989738686f494d3d5c00d0d557:research/catalogue/byte-coverage.json >"$o/frozen.json"
python3 -B "$p/inventory.py" "$o/frozen.json" "$o/inventory.tsv" >"$o/inventory.log"
cmp "$o/inventory.log" "$p/inventory.log"
cmp "$o/inventory.tsv" "$p/inventory.tsv"
mkdir "$o/tls"
RAYON_NUM_THREADS=1 rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu \
  -O -Coverflow-checks=yes -Csave-temps -Clto=thin -Clinker=true -Ccodegen-units=2 \
  --extern "jem_abi=$o/build/objects/libjem_abi.rlib" --out-dir "$o/tls" "$p/tls2.rs"
python3 -B "$p/tls_check.py" "$o/tls" >"$o/tls.log"
cmp "$o/tls.log" "$p/tls.log"
```

Replayed in two dependency output roots, including a fresh offline build.
The extracted object bytes, records, proposed replacement and replay log
were identical. The inventory and TLS check also reproduced. The earlier
probe with one codegen unit gave a 759-byte entry without the seven-byte
cold reload. With three, four, eight and sixteen units both models retained
the earlier instruction order gaps. These exploratory variants supply no
comparison credit. The two-unit run is the retained candidate.

## Residual review

[inventory.log](inventory.log) rechecks target body hashes for every
registered aligned rust-std and compiler-builtins comparison. The frozen
registry has 1,245/1,247 std qualifications and 18/18 compiler-builtins
raw matches. The two getenv examples already have ABCI thread sibling
comparisons with differing referents. The two startup leads are native
library comparisons, both raw-equal. Counts here precede the candidate.

[inventory.tsv](inventory.tsv) lists 112 historical sysroot:std owner
leads still free of aligned windows (190,617 bytes), 33 such FDEs nearest
to an aligned std start (38,732 bytes), one overlap, and the two explicit
caller examples 0x2950340 and 0x54a9c70. No equivalent compiler-builtins
residual surfaced in these sets. Distance uses absolute start-to-start
difference with lower-start tie break. The table records previous owner
and route evidence alongside a new linear decode of each complete FDE,
including direct targets and RIP-relative location references. The
RE-001-node115-rust-std-lead-routing routes are historical. This review
does not establish complete ownership, recover indirect calls, or give
a library denominator. No extent-mismatch credit.

In particular, 0x54a9c70 names l1/src/exchange/begin_block.rs at lines
266, 1396, 1408, 1413 and 1423 alongside once.rs. Keep it with exchange.
The 0x1500e50 candidate reaches the startup quote join 0x15b0450 and
command output 0x1536720. Investigate with node-runtime. Five reserve
leads contain hashbrown raw locations and belong in the #11389 review.

The sole overlap, 0x4752e40, accesses state at +56, loads an empty table
descriptor with its first slot bound to 16 ff bytes and invokes 0x4752de0
on the cold seed path. The cleanup and destructor 0x4752fe0 both call
0x47426e0, which drops pairs of 24-byte buffers at a 48-byte stride.
[tls.log](tls.log) retains a failed RefCell<HashMap<String,String>>
probe, 307 bytes vs 297. The target uses FS−0x450 while the model
uses GOTTPOFF references. No truncation or comparison credit. Next
recover how the external RandomState initialization gets localized
and what codegen context selects the target's two zero stores first.
