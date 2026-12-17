# RE-009 #3910 · Checkpoint removal after the fourth failure

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6125bf5b781004a51180e17b98d2c182ac8f2b81`.
The [standalone probe](../../RE-009-node115-checkpoint-retries/README.md)
at `d372cd5a97689127175e568d1b32ee180b759383` already covers the generic
helper. This integrates the exhausted default removal path into
[src/node115-db/rocksdb-checkpoint/retry.rs](../../../../src/node115-db/rocksdb-checkpoint/retry.rs),
also included by db_home maintenance.

## Evidence

[Selected instruction bytes and data](target.txt) use ELF virtual addresses.
At 0x1698c5e, 0x38b3956 and 0x38c550d the callers supply ten bytes from
0x4659e8 (`remove_dir`) and zero ECX. They dispose of a nonzero return.
The initial short and long path calls at 0x15615ad and 0x15615dd return
zero directly on success. On failure 0x15615f7 saves the first error at
rsp+8. The null override selects three doubles at 0x467738.

Both retry loops bypass formatting on success (0x156176d, 0x15618e8).
Failure drops the previous error and replaces rsp+8 at 0x156178b or
0x1561907. On exhaustion 0x156179e passes the saved name, original
slice and latest error to template 0x44b859. The slice callback
0x15eae30 uses element formatter 0x15ea310. The [shared formatter
trace](../../RE-009-node115-owned-evm-restore/sidecar-retry-error/README.md)
explains decimal Debug and the error Display slot 0x64dfc28.
All three delays fit the ordinary decimal range [0.0001, 1e16).
0x1561806 formats, 0x1561811 wraps the string and 0x1561823 drops
the final underlying error. This ordering supports eager formatting
even when the caller ignores the result.

## Reproduce

From the repository root after make index fde-index. GNU binutils 2.42,
Capstone 4.0.2. Symbol annotations omitted, no byte masks. The parent
verifier rejected 85 mutations. The three raw checks below compare
the probe's recorded target ranges to the ELF.

```bash
p=research/work-items/RE-009-node115-checkpoint-removal-retries
b=artifacts/node/115/hl-node
sha256sum "$b"
objdump --version | head -1
python3 -B "$p/verify_retry.py"
grep -E '^0x(1561530|38c51f0|1698c00)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '000000000(64df6e8|64dfc28|63fe770|63f8f78) '
for r in 1698c4d:1698c70 38b3943:38b3968 38c54fa:38c551f 1561544:1561551 15615ad:15615b9 15615dd:1561606 1561629:1561657 1561765:156182f 15618e0:156191c; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b" |
        sed -nE '/^ [[:xdigit:]]+:/ {s/ <.*//;p;}'
done
for r in 4659e8:4659f2 467738:467750 44b859:44b88f 459298:4592a0 459b50:459b58; do
    objdump -s --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b" | tail -n +5 | sed 's/ *$//'
done
python3 -B - "$p" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
sys.path.insert(0, str(p))
from verify_retry import SHA256, at, load_image
image = load_image()
for mode, va in [('exercise', 0x1561530), ('exercise', 0x15eae30), ('minimal', 0x15ea310)]:
    packet = p.parent / 'RE-009-node115-checkpoint-retries' / (mode + '.json')
    record = json.loads(packet.read_text())
    assert record['target_sha256'] == SHA256
    row = next(r for r in record['records'] if r['start'] == va)
    raw = at(image, va, row['end'] - va)
    assert raw.hex() == row['target_hex']
    print(mode, hex(va), len(raw), 'target bytes matched')
PY
```

Rust and Cargo +stable 1.97.1 (8bab26f4f and c980f4866). Unchanged
src/node115-db/Cargo.lock. Run the first Cargo command with the base
implementation and the patched file from `#[cfg(test)]` onward, then
all commands on the patch. Logs omit build paths and compiler chatter.

```bash
mkdir -p work/w6/remove/tmp
export LC_ALL=C TMPDIR="$PWD/work/w6/remove/tmp" CARGO_TARGET_DIR="$PWD/work/w6/remove/target"
cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml --lib maintenance::retry -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml --test checkpoint_maintenance --test checkpoint_large_maintenance -- --test-threads=1
cargo +stable test --locked --offline --release --manifest-path src/node115-db/Cargo.toml --lib --test checkpoint_maintenance --test checkpoint_large_maintenance -- --test-threads=1
rustfmt +stable --edition 2024 --check src/node115-db/rocksdb-checkpoint/retry.rs
```

[Before](before.txt) 1/3 passed, exit 101. Errnos 1 through 4 yielded
only the fourth OS error. Discarding the result triggered zero Display
calls. [After](after.txt) 6/6 debug and [release](release.txt) 10/10
passed. The fourth error formats once on exhaustion and no error
formats on recovery. Maintenance continues to later rows. Tests used
synthetic fixtures and injected waits. No captured execution.

The private io::Error keeps the last ErrorKind as an offline convenience.
Flattening preserves the host error text but loses direct raw_os_error()
access. No native RocksDB build, timing, custom schedules, ABI, byte
identity or gate claim. The [earlier mismatch](../comparison.json)
belongs to the old implementation. A fresh compiled comparison of the
integrated helper remains open.
