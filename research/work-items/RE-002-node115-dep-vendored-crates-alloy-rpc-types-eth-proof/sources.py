"""Compare six locked registry inputs. Offline by default."""
import hashlib
import json
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError("enable assertions")
crate = "alloy-rpc-types-eth"
root = Path(__file__).parent.parent
tests = [
    ("filter.rs", 1072, 21, "topics[idx] = topic.map(|t| t.into()).unwrap_or_default();"),
    ("transaction/mod.rs", 194, 17,
     "tx.effective_tip_per_gas(base_fee).unwrap_or_default() + base_fee as u128"),
]
matches = {}
for harness in [
    "vendor-census/org-hyper-evm-sync",
    "vendor-census/org-order_book_server",
    "thinlto-std-vendor-census/sv2",
    "vendor-census/reth-workspace-v2.3.0",
    "thinlto-wave3-census/w3_revm41",
    "thinlto-wave3-census/w3_alloy25",
]:
    lock = root/("RE-002-node115-"+harness)/"Cargo.lock"
    pkg, = [p for p in tomllib.loads(lock.read_text())["package"] if p["name"] == crate]
    version = pkg["version"]
    name = crate+"-"+version
    path = Path("work")/(name+".crate")
    if sys.argv[1:] == ["--fetch"] and not path.exists():
        subprocess.run(["curl", "-fsS", "https://static.crates.io/crates/"+crate+"/"+path.name,
                        "-o", str(path)], check=True)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert digest == pkg["checksum"]
    with tarfile.open(path) as z:
        hashes = []
        bits = []
        for file, line, col, expression in tests:
            raw = z.extractfile(name+"/src/"+file).read()
            hashes.append(hashlib.sha256(raw).hexdigest())
            lines = raw.decode().splitlines()
            bits.append(int(len(lines) >= line and lines[line-1] == " "*(col-1)+expression))
        print(harness, version, digest, *bits)
        if all(bits):
            vcs = json.load(z.extractfile(name+"/.cargo_vcs_info.json"), object_pairs_hook=_strict_object_pairs_264_2334)
            print(vcs["git"]["sha1"], *hashes)
            matches[version] = hashes
assert list(matches) == ["2.0.5", "2.1.1"] and matches["2.0.5"] == matches["2.1.1"]
