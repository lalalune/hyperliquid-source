# RE-001 · RocksDB decimal slices and filename initialization

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906).
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and evidence

Which callers of 0x61d0df0 need the entire input to be numeric? Can the
temperature getter model reproduce that decision for the same two bytes
viewed as a single 16-bit element?

The [earlier getter analysis](../RE-001-decimal-keyed-group-sum-115/)
left eight other sites unassigned. The [static replay](verify.py) checks all
ten direct calls in .text, including the instruction boundaries and the
branches after each call. It compares nine complete FDEs (4,323 bytes)
against the [vendor census](../RE-002-node115-vendor-census/) and the
[linked dependency](../RE-002-node115-rocksdb-snappy-source-link/). The
[decoded results](comparison.log) include every extent, symbol role and
digest. All nine already have byte credit.

* The five InternalStats calls at 0x5eeba04, 0x5eed27e, 0x5eee343,
  0x5eef1ff and 0x5ef48b9 require success and zero bytes remaining.
  The temperature getter at 0x5eee310 tests the remainder before loading the
  group count. It compares the full key against a zero-extended byte.
* Five sites belong to ParseFileName at 0x603f190. METADB- (0x603f24f)
  and MANIFEST- (0x603f300) reject a remainder. The ordinary file number
  at 0x603f4d8 needs a dot and at least one following byte, with further
  checks on the extension. OPTIONS- (0x603f466) and .old. (0x603f757)
  accept a numeric prefix. For example, the public routine accepts
  `OPTIONS-12x.dbtmp` as a temporary file numbered 12 and rejects
  `MANIFEST-12x`. See the [19 cases](filenames.log).
* The .init_array relative relocation at 0x63f3930 selects 0x6042ac0.
  Seven pairs of address loads feed the same string constructor at
  0x603ca60. The replay binds each NUL-terminated literal to a .bss
  destination, then checks seven consumer references to six objects in
  ParseFileName. These include OPTIONS- at 0x6505aa0 and dbtmp at
  0x6505a80. The CURRENT object has no consumer claimed here. These are
  static bindings. No initialized memory was sampled.

## Blocker and correction

At 0x61d0e56 the parser reads a byte and advances the cursor by one
at 0x61d0e3c on a valid digit. Iterating a typed memoryview in the
[prior model](https://github.com/lalalune/hyperliquid-source/blob/84a7b6b6179b33b0ae5db74b9e783bfd0d926916/tools/decimal_keyed_group_sum_115.py)
instead read an entire element. That blocked the comparison of the
temperature handler over all 65,536 two-byte slices. A little-endian
word containing 0x37 0x00 was consumed as the single digit 7.
The binary leaves the zero byte unread and the caller rejects the input.

[PR #8880](https://github.com/lalalune/hyperliquid-source/pull/8880)
supplies the byte conversion. The resolution retains the exact integer
readers on main. The prior model differed on 2,560 parser triples and
110 getter outcomes. The combined model agrees on every pair. The
[raw rows](twobytes.bin.gz) are in little-endian word order, with one
byte each for success, numeric result and bytes remaining. The
[probe](probe.cc) calls the public parser and checks the cursor.
Getter results use the disassembled full-consumption condition with
synthetic groups that also exercise wrapping sums. No database is opened.

Three independent checks in the required test run failed before reaching
the missing-entry, duplicate-entry and missing-artifact branches. Their
one-character digests were rejected by the manifest reader. As in the
FDE extent lookup tests, only those three test records now supply
64 hexadecimal characters. The real validation rules and original
expectations are unchanged. See the [before and after log](offline.log).

## Reproduction

Use the librocksdb-sys 0.11.0+8.1.1 crate from the
[existing lock](../RE-002-node115-native-libs-wave2-census/rocksdb0210/Cargo.lock).
The script checks its SHA-256 before extracting into a fresh directory.
RocksDB retains its [upstream license](../RE-002-node115-rocksdb-snappy-source-link/ROCKSDB-LICENSE).
Only the newly compiled public library probe runs. GCC 16.2.1 produced
135- and 2,388-byte bodies versus the node's 151 and 2,018 bytes.
Behavioral results from that build do not add any byte matches.

```bash
p=research/work-items/RE-001-node115-decimal-slices
d=work/decimal-replay
bash "$p/build.sh" ~/.cargo/registry/cache/*/librocksdb-sys-0.11.0+8.1.1.crate "$d"
gzip -dc "$p/twobytes.bin.gz" | cmp - "$d/twobytes.bin"
cmp "$p/filenames.log" "$d/filenames.log"
git show 84a7b6b6179b33b0ae5db74b9e783bfd0d926916:tools/decimal_keyed_group_sum_115.py > "$d/prior.py"
python3 -B "$p/verify.py" --prior "$d/prior.py" | cmp - "$p/comparison.log"
python3 -B research/work-items/RE-001-decimal-keyed-group-sum-115/verify.py
PYTHONPATH=.:tools python3 -B -m pytest -q tests/test_decimal_{keyed_group_sum,index_group_count,index_group_ratio}_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The parser probe covers short inputs. In particular the signed digit
counter for long runs was not exercised. The original model's overflow
and partial-consumption paths remain independently tested. Indirect
callers, allocator and destructor behavior, and full Foundation identity
remain open. No gate changes.
