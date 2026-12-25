"""Negative controls for the stand-in field kinds: rebuild the probe with one struct line changed and compare <Vec<L1ToEvmErc20Transfer> as Clone>::clone
with 0x5b40120 (relocation fields masked). Usage: python3 research/work-items/RE-001-node115-alloc-erc20-transfer-vec-clone/variants.py (from the repository root). Static only."""
import importlib.util, os, re, shutil, sys
from pathlib import Path
HERE = Path("research/work-items/RE-001-node115-alloc-erc20-transfer-vec-clone")
spec = importlib.util.spec_from_file_location("erc20_transfer_vec_clone_build", HERE / "build.py")
b = importlib.util.module_from_spec(spec)
argv, sys.argv = sys.argv, sys.argv[:1]
spec.loader.exec_module(b)
sys.argv = argv
from byte_progress import compare

BASE = "pub token: Token, pub system_address: AlloyAddress, pub contract: AlloyAddress, pub wei: AlloyU256, pub user: AlloyAddress, "
VARIANTS = [
    ("send_to_evm_data without Option", BASE + "pub send_to_evm_data: SendToEvmData,"),
    ("user field dropped", "pub token: Token, pub system_address: AlloyAddress, pub contract: AlloyAddress, pub wei: AlloyU256, pub send_to_evm_data: Option<SendToEvmData>,"),
    ("wei as [u8; 32]", BASE.replace("AlloyU256", "AlloyB256") + "pub send_to_evm_data: Option<SendToEvmData>,"),
    ("committed stand-in", BASE + "pub send_to_evm_data: Option<SendToEvmData>,"),
]
img = b.base.Image(Path(b.ELF).read_bytes())
tmp = Path(os.environ.get("TMPDIR", "work")).resolve() / "erc20-transfer-vec-clone-variants"
orig = (HERE / "probe/src/main.rs").read_text()
try:
    for name, body in VARIANTS:
        src = re.sub(r"pub struct L1ToEvmErc20Transfer \{.*?\}", "pub struct L1ToEvmErc20Transfer { " + body + " }", orig, count=1, flags=re.S)
        (HERE / "probe/src/main.rs").write_text(src)
        try:
            fns = b.compile_probe(0, tmp, b.PROBES[:1])
        except SystemExit as e:
            print(name, "->", e)
            continue
        nm, body_bytes, rels = fns["vec_clone"]
        n = len(body_bytes)
        res = compare(body_bytes, img.rd(0x5B40120, n), rels) if n == 950 else None
        print(name, "-> length", n, "(target 950)", "" if res is None else "non-relocation differences %d" % len(res["non_relocation_difference_offsets"]))
finally:
    (HERE / "probe/src/main.rs").write_text(orig)
    shutil.rmtree(tmp, ignore_errors=True)
