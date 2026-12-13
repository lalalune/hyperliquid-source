# RE-009 • Shard guards, marker formatting and DB writer selection

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. Independent
Rust reconstruction in `src/node115-db`, `src/node115-checkpoint-discovery`,
`home.rs` and `roots.rs`. Only the new offline fixture was executed.

## Target observations

* The open at 0x452470c calls 0x44699c0 (EvmState), and 0x57c65df calls
  0x5a007c0 (Exchange then Rpc). Both render the path and search for each
  rendered shard as a case-sensitive substring. The leading 0x24 in the
  panic template at 0x44dbf5 encodes the message length. The argument is the
  offending shard. Both full guards now compare with real Rust string searches
  through 0x43cd5b0 and 0x59dbff0. This extends the earlier isolated guard
  comparisons in RE-009-node115-db-cgu-logic-byte-matches.
* The default path uses the string at STATIC_CONFIG + 0x18. The initializer at
  0x17785f0 calls 0x17780c0 at 0x1778621 and stores its result at 0x17786b0.
  We identify this as cham_dir. The default arm is compiled only. At 0x45247f2
  and 0x57c66c6 the same setter (0x5d34c40) receives 16 and 32 KiB respectively.
* 0x1696b90..0x1696d23 renders the shard and calls uppercase conversion through
  0x64df678 before formatting the path. Three discovery calls at 0x44692f6,
  0x25d4416 and 0x59fff26 and the retry at 0x1693024 select index 2 and
  test for a regular file. The two accepted names are CHECKPOINT_COMPLETE and
  CHECKPOINT_COMPLETE_EVMSTATE. A mixed-case suffix alone no longer qualifies.
  At 0x1693056 an existing regular typed marker skips the EVM copy call at
  0x169314e. The returned created flag is the inverted predicate at 0x1693168.
  The fixture retains its PathBuf return and leaves completed EVM data and
  global marker state untouched on that branch.
* All six 1,056-byte routers listed in verify.py select the same 29 prefixes
  from two tables (0x6479df0 and 0x64b1038). The relative Debug pointer
  tables at the two formatters (0x3d5ca00 and 0x57e9350) identify indices
  4 and 25 as PortfolioSamples and SettledQuestions. Only indices 21 through
  23 reach writer construction, excluding configuration byte values 10,
  19 through 26 and 32. The byte at STATIC_CONFIG + 0x48 is interpreted as
  aws_name. The target formats dhs/{kind:?} and calls 0x1546700 and 0x1546000.
  routes.tsv holds index, Debug, prefix, shard and the 256-bit decision string
  in unsigned byte order. The enumeration includes potentially invalid configs.

## Comparison and limits

records.json contains target bytes, addresses, exact FDE ends, Rust FUNC
sizes, hashes, relocation sites and resolved operands. rebuilt.hex holds the
unmodified object bodies in record order. Of 38 pairs, two match raw and 34
more match when masking only compiler-emitted four-byte PC32, PLT32 or
GOTPCREL fields with addend -4. Raw agreement is 10,600 of 11,289 bytes in
the aligned pairs. Two reserve helpers at 0x43bd910 and 0x5963a10 measure
127 versus 142 bytes and are retained as failures. Existing registry entries
are preserved. New registered storage ranges cover 579 first-party bytes in
five FDEs. Another 21 ranges (8,179 bytes) belong to dependencies.

The offline API returns typed errors where the node panics. DbHome::new
checks both groups for a shared home. Per-shard opens check their group
before creating directories. Non-UTF-8 paths and empty roots have local
path handling outside the UTF-8 comparison. Writer construction and actual
RocksDB I/O remain outside this probe. The formatter and guard checks do
not establish identity of all transitive callees, allocation code, config
initialization, panic source coordinates, unwind tables or linked ELF layout.
The storage identity gate remains open.

## Reproduce

Use a fresh target directory per comparison from the repository root.

```sh
set -e
p=research/work-items/RE-009-node115-db-shard-guards
t=$(mktemp -d "$PWD/work/shard-guards.XXXXXXXX")
RUSTFLAGS='-C save-temps' CARGO_TARGET_DIR="$t" cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
"$t/release/storage-guards" > "$t/routes.tsv"
python3 -B "$p/verify.py" "$t/release/deps"
for crate in node115-db node115-checkpoint-discovery; do
  for flag in '' --release; do
    cargo +1.95.0 test --offline --locked $flag --manifest-path src/$crate/Cargo.toml
  done
done
for packet in storage-db-closure checkpoint-marker-uppercase latest-checkpoint-markers typed-marker-retry; do
  python3 -B research/work-items/RE-009-node115-$packet/verify.py
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0 ThinLTO with overflow checks, Python
3.14.10. The initial build reproduced in two directories. Both profiles
passed 27 DB tests and five discovery tests each. After integrating the block
table, the rerun passed 31 DB tests per profile. The new object changed
0x1695f80 from 142 to 127 bytes. The original comparison remains in the log.
The [checkpoint display](../RE-009-node115-checkpoint-home-display/README.md)
rebuild returned that helper to 142 bytes, 130 raw and 12 relocation bytes.
[Previous comparison](prior-reserve.json) preserves the shorter Rust body,
record and prior manifest. The collections census owns this window.
All four prior static checks passed.

Proof of change: The initial regression tests exposed three incorrect DB
decisions, mixed-case discovery and a retry overwriting snapshot data. The corrected tests pass. Eleven mutated
instructions or data values, a shifted GOT entry and every aligned corrupted function
entry were rejected. The Rust outputs agree with all 7,424 writer decisions.

Runtime logs: [Offline tests and static comparisons](validation.txt).
