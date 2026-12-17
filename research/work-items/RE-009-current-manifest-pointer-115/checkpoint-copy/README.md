# RE-009 #3910 · Selected MANIFEST length and private CURRENT

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and vendored reference at 660640e041390385a976cbc3bcafabc2d3205036.
Rechecked on 6b41fc802dedeb8a76c2231e57a0d974dfd85469 with identical storage sources.
Extends [CURRENT creation](../checkpoint-save/README.md) from
cb5fb5d22ec2ad509bae234d38c4ae7edcbd4a4c.

## Static observations

[Selected ELF virtual addresses, bytes and relocations](target.txt) follow
the [shard call](../../RE-009-node115-rocksdb-checkpoint-properties/README.md).
The call at 0x1696f11 resolves through 0x64e20d0 to 0x5d342b0.
The C wrapper calls vtable slot zero at 0x5d34301. Checkpoint::Create
stores 0x64d7d20 + 16 at 0x61e05ce. That slot resolves to 0x61e6b70.
The zero in edx at 0x1696f0f controls flushing, independently of file size.

* CreateCheckpoint finds the last byte other than slash at 0x61e6e06
  and appends four bytes from 0x434352 (`.tmp`). Both callback captures
  store r14 (rbp-0x360) at +16. Copy at 0x61e1082 and create at
  0x61e0311 use that same directory, slash and row basename.
* In the live file list, 0x5dd1ad9 and 0x5dd1ae0 load number and size
  separately. Relative to the end of the 0xc8-byte descriptor row,
  -8 sets trim, -0x88 stores number and -0x78 stores size. Type 3
  precedes type 4 (CURRENT). With no replacement bytes, trim at +0xc0
  bypasses hard linking via 0x61e65b9. The zero checksum flag pushed
  at 0x61e744c selects 0x61e6698. The +0x50 size goes by reference
  through r8 at 0x61e6745, then by value to 0x603c060 and 0x603ae70.
* Only zero takes the size query at 0x603afde. POSIX slot
  0x64d02e0 + 0x128 resolves to 0x5ffd970, which calls stat on the path
  and returns st_size. Reads use unsigned min(remaining, 4096).
  Append consumes each nonempty slice and 0x603b813 subtracts its actual
  length. Empty reads with bytes pending yield status 2 and the overlapping
  stores at 0x603bd1b..0x603bd3a spell `file too small`. Completion calls
  Sync at 0x603bcda. The status test at 0x61e5edf prevents advancing
  to CURRENT on failure.

Attribution uses librocksdb-sys 0.11.0+8.1.1 under src/node115-db/vendor,
RocksDB db/c.cc, db/db_filesnapshot.cc, utilities/checkpoint/checkpoint_impl.cc
and file/file_util.cc. Fourteen native ranges agree with the FDE index and
dependency catalogue. GNU binutils 2.42, Python 3.12.3, repository root
after make index fde-index. Text VA minus file offset is 0x1000.
Only misleading nearest-symbol annotations are removed. No byte masks.

```bash
set -eo pipefail
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
python3 - <<'PY'
import csv, glob, hashlib, json
b = open('artifacts/node/115/hl-node','rb').read()
for va in (0x434352,0x43709d,0x962828):
    print(hex(va), b[va:b.index(b'\0',va)])
fde = {int(r['start_va'],16): int(r['end_va'],16)
       for r in csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')}
windows = {r['start']:r for f in glob.glob('research/byte-windows/dep-native-*.json')
           for r in json.load(open(f))['windows']}
for va in (0x5d342b0,0x61e05a0,0x5dd0dd0,0x61e6b70,0x61e5b60,0x61e0fe0,0x61e02a0,0x603c060,
           0x603ae70,0x5ffd970,0x6048e00,0x6054680,0x6052800,0x603a5a0):
    end = fde[va]
    h = hashlib.sha256(b[va-0x1000:end-0x1000]).hexdigest()
    assert (end,h) == (windows[va]['end'],windows[va]['target_body_sha256'])
    print(hex(va),hex(end),h)
PY
readelf -rW "$t" | grep -E '^00000000064(e20d0|d7d30|c96d8|d(02d8|0388|0398|0408)) '
for a in 1698c00 1696e00 5d342b0 61e05a0 5dd0dd0 61e6b70 61e5b60 61e0fe0 61e02a0 603c060 603ae70 5ffd970; do
  end=$(awk -v a="0x$a" '$1==a {print $2}' work/index/node-115-fde.tsv)
  objdump -d -Mintel -w --start-address="0x$a" --stop-address="$end" "$t"
done | grep -E '^ (1698c80|1696f(0f|11)|5d34(2c8|2e3|2ea|2fb|301)|61e05(bb|c6|ce)|5dd1(ad9|ae0|b1e|b29|b55|bcd|bd1|bdb|be2|c6b|c7e|cae)|61e(6b8a|6dfe|6e(06|0b|0f|21|3d|af|b4|bb|d6|e9)|6f(18|4b|57)|7066|7076|73(24|31|38|5e|8b|98|9f|b1|c1|c5|ed|fd)|744c|7454|5b(90|94|9b|d7)|5c12|5d(76|88|92|98|9c)|5e(df|e2|f2)|63(68|6f|92|9d|be|c7|fb)|6411|65(00|0e|23|30|56|b0|b7|b9)|66(ed|f5)|67(30|39|45|53)|68(06|2c)|0ff8|1003|100d|101f|1033|1082|10e4|110c|1113|1140|12(b3|c8|e2)|02c0|0311|0360|037f|0389|03b1|0421)|603(c0a1|c17a|c5e8|c607|ae(a6|a9|be)|af(af|de|e4)|b(000|012|029|093|73d|75a|780|786|7a2|813|818|81d|823|833|83f|843|8aa|8ac|cda|d04|d1b|d2d|d30|d3a))|5ffd9(7a|8c|a2|a7|b0|b5)):' | sed 's/ <_ZNKSt5ctypeIcE8do_widenEc@@Base[+-].*//'
```

## Offline implementation and controls

The Rust staging entry point in src/node115-db/src/rocks_db/current.rs
takes a captured number and size. It calls write_checkpoint_current only
after copying the descriptor into the fresh private shard. InvalidData
represents corruption. The preexisting native adapter in rocksdb-checkpoint/lib.rs
delegates both operations to rocksdb 0.21.0 via checkpoint.create_checkpoint.
Calling the Rust writer again there would target an already published shard.
The separate .kv fixture has no selected RocksDB descriptor.

Cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f), debug profile.
Run from the repository root with the new tests in each variant.

```bash
mkdir -p work/w6/tmp
export CARGO_TARGET_DIR="$PWD/work/w6/target" TMPDIR="$PWD/work/w6/tmp"
cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml --test checkpoint_current --test current_manifest_pointer --test checkpoint_file_inventory --test manifest_live_table_reader
```

* [Base](before.txt) lacks stage_checkpoint_manifest (E0432).
* [Whole file](whole.txt) replaced `if selected_size == 0` with `if true`.
  Both new tests fail, including 4103 bytes for a one-byte selection.
* [Early pointer](early.txt) moved the writer call immediately after
  create_dir. A 4097-byte request on 4096 bytes leaves an invalid CURRENT.
* [Restored](after.txt) passes 11/11, including a later live CURRENT,
  trailing slashes, zero, 4095/4096/4097 and exact EOF. Logs begin with
  the compiler error or test output. The transient absolute directory
  is redacted as `<scratch>`.

Only offline Rust tests ran. This models the two file contents in a fresh
directory. It leaves partial staging to the caller. No live selection lock,
other rows, stale cleanup, sync/close semantics, rename, marker, runtime
or binary equivalence claim. No gate change. Next trace how the last WAL
row selects its copy limit alongside the descriptor.
