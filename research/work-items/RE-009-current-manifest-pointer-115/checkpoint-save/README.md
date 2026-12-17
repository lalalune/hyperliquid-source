# RE-009 #3910 · Saving the checkpoint CURRENT pointer

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial source 4b57a642b8a5a6c88d9ce2615250aa4c0107a62d, rechecked on
38362773bb6113736a7bf2a6af2315667fafc6ae. The parent packet reads CURRENT.
The missing inverse is how a checkpoint writes this file when the live
manifest could change after the file list was captured.

## Static observations

[Selected instructions, literals, relocations and full range hashes](target.txt)
use ELF VAs. Ten indexed FDE ranges agree with the native dependency catalogue.
For attribution see the vendored librocksdb-sys 0.11.0+8.1.1 sources
`db/db_filesnapshot.cc`, `file/filename.cc`, `utilities/checkpoint/checkpoint_impl.cc`,
`file/file_util.cc` and `env/fs_posix.cc` at the source revision above.

* At 0x61e5c12 the DBImpl vtable slot 0x64c9368 + 0x370 resolves to
  0x5dd0dd0. The value loaded at 0x5dd1ad9 feeds DescriptorFileName at
  0x5dd1b29. Its format at 0x44d0b9 is `MANIFEST-%06llu`. The next row
  takes the string at 0x6505ac0 initialized from `CURRENT` at 0x43d6d4.
  The two appends (0x5dd1d21, 0x5dd1d4d) build the descriptor basename
  plus one LF. Size is the original length plus one.
* At 0x61e5d88 the 0xc8-byte row's replacement length (+0xa8) selects
  ordinary transfer if zero. A mismatch against size (+0x50) takes the
  inconsistent-size error. Equality passes name and replacement (+0xa0)
  to the create callback at 0x61e6556. CreateCheckpoint sets this callback
  at +0x18 of the object at rbp-0x300 and passes it in r8 at 0x61e7454.
  The callback at 0x61e02a0 calls CreateFile at 0x61e0421.
* CreateFile dispatches through +0xb8 before calling WritableFileWriter::Append
  at 0x603a90d. The PosixFileSystem address point 0x64d02e0 gives slot
  0x64d0398, NewWritableFile. At 0x6000481 it clears r8d. The adjacent
  ReopenWritableFile sets it to one. For ordinary writes the compare,
  borrow and mask at 0x5fffe6d subtract 0x200 from 0x441 for zero, yielding
  0x241 (write, create, truncate). Reopen keeps 0x441 (append). Both
  reach open at 0x5ffff11.

**Inference.** The offline writer can generate CURRENT from the supplied
manifest number and replace all prior bytes. Six digits is a minimum.
A stale longer pointer is a discriminator for the open flags. Its presence
in a real private checkpoint directory is unproven.

## Reproduce

From repository root after `make index fde-index`. GNU binutils 2.42,
Python 3.12.3. The following static extraction uses the observed .text
VA minus file offset of 0x1000 and identical .rodata offsets. It removes
unrelated nearest-symbol annotations only. No byte masks.

```bash
set -eo pipefail
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
python3 - <<'PY'
import csv, glob, hashlib, json
b = open('artifacts/node/115/hl-node','rb').read()
for va in (0x43d6d4,0x44d0b9,0x4451e9,0x960d30,0x96ce90,0x973d20):
    print(hex(va), b[va:b.index(b'\0',va)])
fde = {int(r['start_va'],16): int(r['end_va'],16)
       for r in csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')}
windows = {r['start']:r for f in glob.glob('research/byte-windows/dep-native-*.json')
           for r in json.load(open(f))['windows']}
for va in (0x5dd0dd0,0x603df00,0x61e6b70,0x61e5b60,0x61e02a0,0x603a5a0,
           0x6054680,0x6000460,0x6000410,0x5fffdf0):
    end = fde[va]
    h = hashlib.sha256(b[va-0x1000:end-0x1000]).hexdigest()
    assert (end,h) == (windows[va]['end'],windows[va]['target_body_sha256'])
    print(hex(va),hex(end),h)
PY
readelf -rW "$t" | grep -E '^00000000064(c(9190|9360|96d8)|d(0238|02d8|0398|03a0)) '
for a in 6042ac0 5dd0dd0 603df00 61e6b70 61e5b60 61e02a0 603a5a0 6000460 6000410 5fffdf0; do
  end=$(awk -v a="0x$a" '$1==a {print $2}' work/index/node-115-fde.tsv)
  objdump -d -Mintel -w --start-address="0x$a" --stop-address="$end" "$t"
done | grep -E '^ (6042b(02|09|0c)|6042afb|5dd1(b16|ad9|b1e|b29|bdb|c6b|c7e|c85|c8c|cae|cb5|cd8|d18|d1b|d21|d3e|d43|d4d|dda|de2|de6)|5dd2a(76|7a)|603df(06|15|49)|61e(6e1a|6e25|7338|734a|735a|735e|73fd|7454|5b9b|5c12|5d88|5d8f|5d92|5d98|5d9c|5e0d|5e60|6523|6530|6550|6556|02cd|0411|0421)|603a(600|637|6ea|8e6|902|90d|9aa)|60000(78|7e|81)|60004(31|37|81|84)|5fff(e04|e4c|e61|e63|e68|e6d|e70|e72|e78|e7e|e86|e88|e8e|e92|e98|e9c|ea5|eaf|eb2|eb4|f03|f11)):' | sed 's/ <_ZNKSt5ctypeIcE8do_widenEc@@Base[+-].*//'
```

## Offline regression

Cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f), debug test profile.
Use the same new test with each source variant. Logs start at the compiler
error or test output, omitting build paths.

```bash
export CARGO_TARGET_DIR="$PWD/work/w6/target"
export TMPDIR="$PWD/work/w6/tmp"
mkdir -p "$TMPDIR"
cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml \
  --test checkpoint_current --test current_manifest_pointer --test checkpoint_file_inventory
```

[Base](before.txt) lacks the writer (E0432). The [append control](append.txt)
replaced the fs::write expression in `src/node115-db/src/rocks_db/current.rs`
with the following and left two lines after MAX followed by 7.

```rust
use std::io::Write;
let mut file = fs::OpenOptions::new().create(true).append(true).open(directory.join("CURRENT"))?;
writeln!(file, "MANIFEST-{manifest_number:06}")
```

[Restored implementation](after.txt) passes all six tests, including the
six-to-seven-digit transition, reader round trips, preservation of a separate
descriptor and failure when CURRENT is a directory. Only Rust tests ran.
The helper models file bytes in an existing isolated directory. It does not
assemble live rows, accept inconsistent sizes, emulate Sync or close errors,
or establish runtime dispatch, ABI or compiled equality. No gate claim.
Next trace how the paired MANIFEST copy enforces the captured size.
