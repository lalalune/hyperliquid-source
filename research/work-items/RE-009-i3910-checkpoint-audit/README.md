# RE-009 · #3910 · Checkpoint receipt and MessagePack admission

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis and offline execution of independently written Rust.
The captured executable was read only as data.

The slot 31 rebuild used a shared 32-byte visitor for account balance and
code hash, and rejected text-encoded contract bytes. This could admit an
invalid account or skip a valid row, changing the root after reopening a
received checkpoint. [The reader](../../../src/hl-node/src/checkpoint_root/evm_db_lt_hashes.rs)
now keeps the three binary readers distinct. No dependencies changed.

| File | SHA-256 |
| --- | --- |
| Reader before | `b96fa773ea9311eedac4bd367ea0fc36997dbabd5e6786e7078eeb415e5568ad` |
| Reader after | `a22b430d9c61e59103961177337613c3d6a345e9cd5b8ce444db37fe1b94986a` |
| [Integration tests](../../../src/hl-node/tests/checkpoint_evm_rocksdb_root_115.rs) | `bf2a25e9e08ea9fb8266f825c58f06a85eba5027f1c18eaf99ababdbffa48047` |

## Evidence for admission

[trace.json](trace.json) contains bytes and instructions for 147 sites.
The checker decodes each enclosing FDE and verifies the call operands,
seven GOT links and 23 signed jump-table entries. Replacing each selected
instruction with a NOP, changing each indirect callee by one and flipping
one bit of each selected jump displacement must fail.

* The account scan at 0x3d4af52 calls 0x3d48330, then 0x3262b90.
  The contract scan at 0x3d4b675 calls 0x3d484f0, then 0x3916520.
  Both initialize a binary decoder with maximum depth 32. The wrapper
  accepts a decoded value without requiring exhaustion of the input.
* The binary branch at 0x3262e7a reaches 0x3262fcd and calls 0x3151e90.
  Its BIN8 path reads exactly 32 big-endian bytes through 0x43ca520.
  ARRAY16 and ARRAY32 reach the error visitor at 0x431e380. Valid UTF-8
  STR8 reaches another error at 0x431eef0. The other mode at 0x3244cc0
  is outside this persisted binary path.
* Code hash calls at 0x3262eae and 0x32640ac instead reach 0x3350c00.
  Besides 32 binary bytes, this accepts a byte sequence and hexadecimal
  text decoding to 32 bytes. Contract code uses 0x31a0a10 with variable
  length. After decoding, the 0xef01 check at 0x39165e7 requires exactly
  23 bytes and version zero. A lone 0xef is valid.
* At 0x3d44cc0 the first 32 array elements must return tag 9 from
  0x14bae70. If another element is declared, 0x3d44dc2 first decrements
  the remaining count. The extra call at 0x3d44f22 routes tag 9 to an
  invalid length of 33. Nil reaches 0x14bb11b, 0x1513f30 and 0x14a9620
  which stores tag 6. The drop switch at 0x7bc97c then reaches
  0x3d44f79 and the success copy at 0x3d44f90. The outer reader
  independently rejects unconsumed elements at 0x3350ff1. Thus a failed
  33rd u8 conversion can pass while a 33rd byte or a 34th item fails.
* 0x3d47590 and 0x3efaeb0 call 0x167a9c0 and 0x167afd0 respectively.
  They strip one lowercase `0x`. Both allow mixed-case hex digits.
  The checker compares all 256 entries at 0x46d50c and the equivalent
  SIMD lane predicates in both functions. `X` and `x` are invalid digits
  after a stripped prefix. The local const-hex 1.20.0 also strips `0X`,
  so both text readers guard against this broader behavior. A binary
  value beginning with those bytes stays raw. Invalid UTF-8 STR8 takes
  the byte fallback after 0x16815e0 in all three readers.

The checker reuses compiled bodies and their recorded field masks from
earlier packets. It reproduces every raw difference offset and verifies
zero differences off those masks. There is no new window or identity credit.

| Reader | Prior comparison | Raw equal | Mask bytes |
| --- | --- | ---: | ---: |
| Account | [0x3262b90](../RE-009-i3910-account-visitor/) | 5655/5937 | 292 |
| Contract | [0x3916520](../RE-009-i3910-contract-decoder/) | 771/834 | 64 |
| Balance | [0x3151e90](../RE-001-i3906-foundation-relocations-wave6/) | 1943/2066 | 124 |
| Code hash | [0x3350c00](../RE-011-alt-evm-decoders/) | 1931/2058 | 132 |
| Bytecode | [0x31a0a10](../RE-011-alt-evm-decoders/) | 2012/2137 | 132 |

## Offline results

[shapes.py](shapes.py) constructs MessagePack, the expected include/skip
decision and full element bytes by hand. The [element layouts](../RE-009-node115-checkpoint-hash-batches/)
at 0x3c29090 and 0x3c29210 supply the expected preimages. [vectors.tsv](vectors.tsv)
and [result.tsv](result.tsv) use `-` for rejection.

| Table | Accepted / total | Old mismatches | Earlier typed probes | Revised mismatches |
| --- | ---: | ---: | ---: | ---: |
| Ea | 22/46 | 11 | 1 | 0 |
| Ec | 14/32 | 6 | 2 | 0 |

The three typed-probe discrepancies are the local uppercase prefix extension.
The 17 prior application failures remain in the results. [project.py](project.py)
reverses [before.patch](before.patch) in scratch, verifies both reader hashes
and projects the actual before and after functions. [compare.rs](compare.rs)
also runs the previous account and contract probes with their typed U256,
B256, Bytes and checked bytecode readers. [offline.log](offline.log) records
the clean Linux rebuild using the locked checkpoint-hash graph.

[native.log](native.log) extracts the other Linux run with the actual hl-node
manifest and native RocksDB. All 29 tests passed. Two new tests exercise the
reader split and a receipt through Done, marker check, reopen, rebuild,
59-slot reduction and digest verification. One altered contract byte fails
the digest check, removes the height and permits a retry. The expected EVM
elements are assembled independently. The receive test supplies admitted
input and uses the existing synthetic full-state overlay for the remaining
slots. It shares the reducer with the implementation and does not establish
an independent full-state root, production snapshot decoding or network
admission. Existing native tests cover a real file-size-limited WAL write,
a process killed before Done, a separately torn WAL tail, restore and prune.
No power-loss or captured checkpoint equivalence is inferred.

The binary decoder retains the original depth limit and bounded initial
allocation hint (4096 for a contract sequence). The hint does not cap
accepted length. Allocation failures, exhaustive malformed inputs, exact
diagnostics, native instruction identity for the new Rust and all other
checkpoint tables remain outside this comparison.

## Replay from the checkout root

Python 3.12 with Capstone 5.0.7 and the [storage reference checker](../RE-009-i3910-storage-reference-check/)
dependencies is sufficient for static replay. The two builds use Linux
x86-64, Rust 1.95.0, the existing offline graph and a native C++ toolchain
with libclang for RocksDB. Give the projection a fresh output directory.

```sh
p=research/work-items/RE-009-i3910-checkpoint-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
mkdir -p work
bash "$p/build.sh" work/checkpoint-audit-projection
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0
export CARGO_TARGET_DIR="$PWD/work/receipt/target"
export LIBCLANG_PATH="$(dirname "$(find /usr/lib/llvm-*/lib -name 'libclang.so*' | head -1)")"
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --test checkpoint_evm_rocksdb_root_115 --test native_receipt \
  --test checkpoint_kill --test native_gossip_checkpoint -- --test-threads=1
```
