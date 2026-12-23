"""Assemble the probe from the licensed batch 6 and 0x0812 harnesses in scratch."""
from pathlib import Path
import shutil

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BASE = PACKET.parent / "RE-011-node115-evm-identity-batch-6/harness"
RESERVE = PACKET.parent / "RE-011-node115-reserve-read-0812-partial/harness"
WORK = ROOT / "work/i3918-step2-b"
HARNESS = WORK / "test/harness"


def cut(src, start, stop):
    i = src.index(start)
    return src[i:src.index(stop, i)]


def prepare(checks=False):
    h = HARNESS
    shutil.copytree(BASE, h, dirs_exist_ok=True)
    # Use system jemalloc for the local executable. No native allocator rebuild.
    manifest = (BASE / "Cargo.toml").read_text().replace(
        'tikv-jemallocator = { path', 'tikv-jemallocator = { features = ["unprefixed_malloc_on_supported_platforms"], path', 1)
    (h / "Cargo.toml").write_text(manifest)
    shutil.copyfile(RESERVE / "errors/src/lib.rs", h / "errors/src/lib.rs")
    store = (RESERVE / "bole/src/lib.rs").read_text()
    store = store[store.index("pub const SCALE:"):]
    store = store.replace("#[repr(C)]\npub struct Reserve {", "#[derive(Default)]\n#[repr(C)]\npub struct Reserve {")
    balances = (BASE / "balances/src/lib.rs").read_text().replace("Entry", "SpotEntry").replace("Store", "SpotStore")
    (h / "balances/src/lib.rs").write_text(balances + store + (PACKET / "store.rs").read_text())
    # The only observed field of Spot is a count. Avoid allocating arbitrary vectors.
    state = (BASE / "state/src/lib.rs").read_text().replace(
        "pub tokens: Vec<[u64; 4]>,", "pub unread_28: [u64; 2], pub count: usize,")
    (h / "state/src/lib.rs").write_text(state)
    spot = (BASE / "src/main.rs").read_text()
    reserve = (RESERVE / "src/main.rs").read_text()
    top = cut(spot, "#![forbid", "#[inline(always)]\nfn run_read")
    top = top.replace("    pub spot: &'a Spot,", "    pub spot: &'a Spot,\n    pub unread_18: [u64; 6],\n    pub lending: &'a Lending,")
    top = top.replace("SpotBalance", "PositionArgs").replace("asset", "token").replace("use tokens::", "use assets::")
    gas = cut(reserve, "#[inline(always)]\nfn run_read_vec", "fn read_mark").replace("run_read_vec", "run_read")
    token = cut(spot, "fn check_token(", "/// An outcome").replace("spot.tokens.len()", "spot.count")
    new = (PACKET / "position.rs").read_text()
    end = spot[spot.index("/// Ballast only"):].replace("keep(spot_balance ", "keep(lending_position ")
    end = end.replace("    keep(lending_position ", "    keep(amounts as fn([[u64; 2]; 2], Keys<'_>) -> (Amount, Amount));\n    keep(lending_position ")
    if checks:
        end = (PACKET / "check.rs").read_text()
    (h / "src/main.rs").write_text("\n".join([top, gas, token, new, end]))


if __name__ == "__main__":
    prepare()
