# RE-002 #3929 · HSE closure-drop replay

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of two existing rust-std dependency windows. No credit change.

## Blocker and scope

After c07914aa86cb7bc290be558d8364ed70d4a71252, replay on
f13a3ea24b77d36addabb8988c7574d1860f744e stopped at 0x2deff30.
The same failure persists on b378c1f232db618d50a289db987dc69acd992324
([before.log](before.log) is the original failure with checkout paths removed). The occupancy scan includes RE-009 maintenance
thread comparisons from cc1978bb20b6708763de12a7bc4a5bf392b297cf.
The 31 previously reviewed peers did not include these two records.

Replay now checks the registry-pinned RE-009 compiled.json and bodies.bin,
the exact HSE owner from the census delta, the target slices, identical
object bytes and relocation records, and the full comparison. Only the
two checked (path, index, record) tuples pass the existing peer check.
Generation still reserves these intervals. The audit rejects a one-byte
owner offset change and an invalid compiled.json pin.

## Observations

| ELF VA range | HSE index | RE-009 index | Raw equal | Outside relocations |
| --- | ---: | ---: | ---: | ---: |
| 0x2deff30..0x2deffae | 1276 | 9 | 102/126 | 98/98 |
| 0x2df41c0..0x2df423e | 1280 | 10 | 102/126 | 98/98 |

Both complete .text FDEs compare to source SHA-256
`08ec10095b13f8029bf19a7a58464721b0d83a958072e2697c50923b8fa02f53`
at HSE offset 115660 and RE-009 offset 2953. Four-byte fields with
addend -4 are GOTPCREL at 23, 61, 108, 122 and PLT32 at 31, 80, 116.
[Target instructions and RELATIVE addends](target.log) show the same
direct call to 0x2dfd590. The first indirect calls resolve to 0x457c3f0
and 0x5a8bd70 respectively. The indirect tail jumps resolve to 0x5bc2a80
and 0x5a8f070. These destinations distinguish the two instances even
though the object bytes agree. Exact Rust types and helper closure remain
open. Compare the distinct indirect callees before inferring shared behavior.

## Reproduce

Run at the repository root with Python 3.12.3, Capstone 4.0.2 and GNU
binutils 2.42. Run the same census command before and after the patch.
[After replay and tests](after.log) use committed rustc 1.95.0 comparison
inputs. Host Cargo 1.97.1 and rustc 1.97.1 were used for version checks
and offline harness metadata only. No rebuild or captured execution.

```bash
p=research/work-items/RE-002-i3929-harness-same-extent-census
cargo +stable metadata --locked --offline --no-deps --format-version 1 --manifest-path research/work-items/RE-002-i3929-revm-alloy-ruint-tls-census/harness/Cargo.toml > /dev/null
python3 "$p/census.py" --verify
python3 -m unittest discover -v -s tests -p 'test_audit_i3929_harness_same_extent*.py'
python3 -m unittest discover -v -s tests -p 'test_abci_maintenance_thread_115.py'
make fde-index
set -eo pipefail
node=artifacts/node/115/hl-node
sha256sum "$node"
grep -Ei '^0x(2deff30|2df41c0)\b' work/index/node-115-fde.tsv
for start in 0x2deff30 0x2df41c0; do
  objdump -d --start-address="$start" --stop-address=$((start+126)) "$node" | grep -E 'lock decq|call |jmp '
done
readelf -rW "$node" | grep -Ei '^0+(64e6ec8|64e7288|64dfe60|64e7410|64df4c0) '
```

The first GOTPCREL field also serves as a negative control. Flipping its
low bit in memory preserves relocation qualification but changes the target
digest. Replay rejects each mutation separately. The following commands
produce the last three lines of after.log with the same shell variable p.

```bash
PYTHONPATH="$p" python3 - <<'PY'
import census as c
data = bytearray((c.ROOT / c.TARGET).read_bytes())
assert c.sha(data) == c.TARGET_SHA256
text = next(s for s in c.sections(data) if s["name"] == ".text")
reg = c.load_registry(c.ROOT)
doc = c.json.loads((c.HERE / "census.json").read_text())
obj = (c.HERE / "bodies.bin").read_bytes()
for i in (1276, 1280):
    r = doc["records"][i]
    start, end = r["start"], r["end"]
    owners = [w["id"] for w in reg["windows"] if w["target"] == "node115" and w["start"] < end and w["end"] > start]
    assert owners == [r["id"]]
    at = text["offset"] + start - text["address"]
    off = r["source_offset"]
    data[at + 23] ^= 1
    assert c.compare(obj[off:off+126], data[at:at+126], r["relocations"])["relocation_qualified"]
    try:
        c.reviewed_peers(reg, doc, obj, data, text)
    except AssertionError:
        print(owners[0], "sole owner, +23 mutation still relocation-qualified, rejected by peer replay")
    else:
        raise AssertionError("corrupted operand accepted")
    data[at + 23] ^= 1
assert len(c.reviewed_peers(reg, doc, obj, data, text)) == 33
print("both restored, 33 peers accepted")
PY
```

The original wave 2 failure at 0x1511b30 was independently addressed
upstream by 4d489fab486b64a60db3917d73b91bbd5e6e9c4b. The three-wave
and maintenance test runs in after.log include that revision on
b378c1f232db618d50a289db987dc69acd992324 with this patch. The original
HSE replay was repeated successfully on 2ae684a4af2ca88ecd9ef51fa0b6f50b452ef84a.
The same replay passed on efdf5df6ddf3b04aa400dc15bb303294bee1ace8 with byte-identical output.
