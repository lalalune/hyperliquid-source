"""Negative controls for the stand-in types: rebuild the probe with one type changed and compare both collect bodies with
0x5ba1dd0 (1122 B) and 0x5b885c0 (641 B), relocation fields masked.
Usage: python3 research/work-items/RE-001-node115-alloc-address-keys-collect/variants.py (from the repository root). Static only."""
import importlib.util, os, shutil, sys
from pathlib import Path


def _rmtree_strict(path):
    """rmtree that tolerates a missing path but surfaces real deletion errors."""
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        pass

HERE = Path("research/work-items/RE-001-node115-alloc-address-keys-collect")
spec = importlib.util.spec_from_file_location("address_keys_collect_build", HERE / "build.py")
b = importlib.util.module_from_spec(spec)
argv, sys.argv = sys.argv, sys.argv[:1]
spec.loader.exec_module(b)
sys.argv = argv
from byte_progress import compare

U32 = [("keys_of_map(map: L1Map<Address, u64>)", "keys_of_map(map: L1Map<Address, u32>)"), ("1u64", "1u32"), ("2u64", "2u32"), ("3u64", "3u32")]
K56 = [("pub n: u32,", "pub n: u32,\n    pub m: u64,"), ("n: 0 }", "n: 0, m: 0 }"), ("n: 1 }", "n: 1, m: 0 }")]
K40 = [("    pub b: u64,\n", ""), ("b: 1, ", ""), ("b: 2, ", "")]
VARIANTS = [("committed stand-ins", []), ("map value u32 (24-byte VecDeque row)", U32),
            ("Key48 plus a u64 (56-byte key)", K56), ("Key48 without b (40-byte key)", K40)]
TARGETS = {"map_keys": 0x5BA1DD0, "set_addresses": 0x5B885C0}
LEN = {"map_keys": 1122, "set_addresses": 641}
img = b.base.Image(Path(b.ELF).read_bytes())
tmp = Path(os.environ.get("TMPDIR", "work")).resolve() / "address-keys-collect-variants"
main = HERE / "probe/src/main.rs"
orig = main.read_text()
try:
    for name, subs in VARIANTS:
        src = orig
        for old, new in subs:
            assert old in src, old
            src = src.replace(old, new)
        main.write_text(src)
        fns = b.compile_probe(0, tmp)
        for key, va in TARGETS.items():
            nm, body, rels = fns[key]
            n = len(body)
            res = compare(body, img.rd(va, n), rels) if n == LEN[key] else None
            print(name, "|", key, "-> length", n, "(target %d)" % LEN[key],
                  "" if res is None else "non-relocation differences %d, relocation_qualified %s" % (len(res["non_relocation_difference_offsets"]), res["relocation_qualified"]), flush=True)
finally:
    main.write_text(orig)
    _rmtree_strict(tmp)
