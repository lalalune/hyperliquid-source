"""The Action destructor at 0x38f74f0: second users of three coin-keyed map destructors keep them calls."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
units2 = runpy.run_path(str(PACKETS / "RE-005-i3912-action-drop-units-2/check.py"))
collect, check, R = (units2[k] for k in ("collect", "check", "R"))
collect.__globals__.update(CASES={0x38f74f0: ("coin-maps", "Action", 4108)},
                           CONTROLS=("control-set-iter", "control-r"))


EXPECTED_README_MD_EXACT = ['# RE-001 rust-core p06 · The Action destructor at 0x38f74f0 with three coin-map destructors out of line', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node,', 'SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Question: [RE-005-i3912-action-drop-units-3](../RE-005-i3912-action-drop-units-3/README.md) left 0x38f74f0 (4,108 bytes) open as a sibling of', '0x51c1f00. What separates it?', '', '## Result', '', '| FDE extent | Type | Bytes | Units | Raw equal | Fixed bytes |', '|---|---|---:|---:|---:|---:|', '| 0x38f74f0..0x38f84fc | Action | 4,108 | 6 | 3,682 | 3,640/3,640 |', '', 'Every byte outside a relocation field is equal, and so are CIE, CFI, exception table (204 bytes) and the three jump tables (118, 11 and 28 rows).', 'The type definitions are those of `src/node115-alt-trading-action-deserialize` with the layout stand-ins of the earlier packets', '(`build.sh`; two of the earlier `deploy.rs` stand-ins are part of the source by now and are no longer applied).', 'The window is registered under `action-wire` (the owner of the Action type), not under rust-core.', '', '## What selects this variant (observations on the rebuild)', '', 'Compared with the `retain.rs` of units-3:', '', '- The node tail-calls three `BTreeMap` destructors keyed by coin (`jmp 0x39354e0`, `0x39336f0`, `0x3930340`), each with the drop of the owned', '  iterator expanded inside. The rebuild gives that shape when each of these map types has a second user of `BTreeMap::drop` (`users::dispose`)', '  and no user that consumes it by value (the `users::rows` users of units-3 for the coin maps are gone). The value types are', '  `Unvalidated<MarginTableId>`, `MarginMode` and `Option<u64>`.', '- There is no outside user of `btree_set::IntoIter<Asset>::next` (control `control-set-iter`: 4,026 bytes).', '- The destructor of `RegisterAssetRequest` has no other user (control `control-r`: 4,041 bytes); that of `Option<DecimalString>` has one.', '', 'As in the earlier packets, the build shows that such users are sufficient; which node functions they are is unknown. The weights and the unit', 'count are build devices.', '', '## Limits', '', '- Callees are recorded, not claimed. offline.log lists the eleven calls whose target differs from the callee of the same build: map destructors', '  and iterator steps with stand-in key or value types (14 to 770 fixed bytes apart, or another length) and a `VoteGlobalAction` destructor', '  (763 bytes against 772).', '- A destructor shows layout, not names. The names come from `src/node115-alt-trading-action-deserialize`.', '- Final placement and whole-ELF identity are open. No gate changes.', '', '## Reproduce', '', 'Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools 0.33, from the repository root with fresh directories under work/.', 'Nothing is executed except the compiler; `true` stands in for the linker.', '', '```sh', 'p=research/work-items/RE-001-node115-rust-core-p06-action-drop-coin-maps', 'bash research/work-items/RE-005-i3912-action-u8/build.sh work/act0 work/actdeps', 'bash $p/run.sh work/cm- work/actdeps; python3 -B $p/check.py --build work/cm-', 'python3 -B $p/check.py | cmp - $p/offline.log', '(cd $p && sha256sum -c MANIFEST.sha256)', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['b996046ffa16e419f1f201e736a6ab973465c41ab4d60a23417c992f683c1e39  bodies.bin', 'f06ed5fce73f31afcc756f91158bd465d11f45a11257a9ab53d002595d3e430b  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '926897db2461068da98f68b6da8721656b83e11d44ace9cae874e023b6070daf  comparison.json', '3a3fe5ff273eff791abe2e89fd01a1a19fae2def7be199ef6ff0de0e102fffbb  offline.log', 'f234574d6e26ecc0adc639c6ecc7df210a3bfc7a94643ecc76c9e74efc937a0d  README.md', '810a65f4facba53c3c2b16032c7b29c9f9832db2b28552af9ff83018775163fe  retain.rs', 'ae3f4c5844444f363385eb2c540849073ca2ac40b1a6d3296f3ebd55a6385649  run.sh', '733f720b3266a9648f16511fabbf6e8e33b3875809cd4d8c4af5764aa936cf28  users.rs']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-rcp06-action-drop-coin-maps-"
    R.SHARD = R.ROOT / "research/byte-windows/rust-core-p06-action-drop-coin-maps.json"
    if not R.SHARD.exists():
        R.SHARD.write_text(json.dumps({"schema_version": 1, "windows": []}) + "\n")
    print("registered", R.register(units2["image"], R.unpack(doc)))
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    units2["base"]["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", help="path prefix given to run.sh")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
            data.write_bytes(blob)
        assert json.loads(meta.read_text()) == doc and data.read_bytes() == blob
    doc = json.loads(meta.read_text())
    check(doc, data.read_bytes())
    if args.register:
        register(doc)
