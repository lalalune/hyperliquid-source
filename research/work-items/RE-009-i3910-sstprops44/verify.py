"""Verify the #115 property scope, source pins and Linux reference logs."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys

from cases import BASE, PREV, generate
from results import validate
from trace import HERE, TARGET, digest, encoded, trace

BLOCK = Path("src/node115-db/src/block_reader")
VENDOR = Path("src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb")
PRODUCTION = "bed6f1356fe180518143e931e6cfcd5c6cd2afd72578a1a013aa0b5f79c10905"


def pinned(path, sha):
    raw = path.read_bytes()
    assert digest(raw)==sha,path
    return raw


def sources(root):
    assert BASE["base"]=="c295616751a1ad74f1c2441cd8f9eb0902e19035" and BASE["target"]==TARGET
    pinned(PREV/"records.json","77fca642e88aa9e612508d99fa3502fa6a8d041d88b047c0f1a63b2766816e73")
    index = pinned(HERE/"upstream.sha256","458c302ed9aa9135b8ca05d5f640c42ccd6804299b42b858d4d81f2538b038aa")
    for line in index.decode().splitlines():
        wanted,name=line.split("  ")
        pinned(VENDOR/name,wanted)
    log = (HERE/"native.log").read_text(encoding="utf-8")
    libs = [line for line in log.splitlines() if line.endswith(".a")]
    prior = (PREV/"logs/native.log").read_text(encoding="utf-8")
    assert len(libs)==6 and all(item in prior for item in libs)
    assert digest((HERE/"reference.cc").read_bytes()) in log
    build = (HERE/"reader.log").read_text(encoding="utf-8")
    assert "3 passed; 0 failed" in build and PRODUCTION in build
    for name in ("adapter.rs","main.rs","stage.py"):
        assert digest((HERE/name).read_bytes()) in build
    pinned(root/BLOCK/"block_contents/properties.rs",PRODUCTION)
    with TemporaryDirectory() as tmp:
        staged = Path(tmp)
        out = subprocess.check_output([sys.executable,"-B",str(HERE/"stage.py"),str(root),tmp])
        assert out.decode().strip() in build
        for name in ("block_reader.rs","block_reader/footer.rs","block_reader/index_policy.rs",
                     "block_reader/stored_block.rs","block_reader/block_contents/properties.rs"):
            assert digest((staged/name).read_bytes())+"  "+name in build
    print("Production",PRODUCTION)
    print("Pinned Rust reader modules, native library build and 13 upstream files")


def controls(fresh):
    data = generate()
    raw = ("\n".join(req for req,_,_ in data.values())+"\n").encode()
    assert digest(raw)=="ea81f9b0d7d0b176b3b35f9577de0683d86ac7886dbf2d6a72071f91d4052ea5"
    replay = (HERE/"replay.log").read_text(encoding="utf-8")
    assert digest(raw) in replay and "Reader virtual memory limit KiB 32768" in replay
    for name in ("rust-results.log","native-results.log"):
        assert digest((HERE/name).read_bytes())+"  "+name in replay
        if fresh:
            assert (fresh/name).read_bytes()==(HERE/name).read_bytes()
    if fresh:
        assert (fresh/"cases.txt").read_bytes()==raw
    validate(HERE/"native-results.log",HERE/"rust-results.log")
    print("Read limit 32768 KiB, case stream",digest(raw))


def main():
    parser = ArgumentParser()
    parser.add_argument("--proposal",type=Path,default=Path("."))
    parser.add_argument("--fresh",type=Path)
    args = parser.parse_args()
    print("Linux node #115",TARGET)
    sources(args.proposal)
    records,lines=trace()
    assert encoded(records)==pinned(HERE/"records.json","677ac86f92a115c35a68e723d4fff517deeccb4bfe18d13050b8b4c618f33ea9")
    assert lines==pinned(HERE/"instructions.tsv","b715fc68170f9eb629be989c1958395c66a2c95f741e2dc0672c21237474b281")
    assert [len(records[k]) for k in ("bodies","references","slots","literals")]==[17,57,6,11]
    print("17 FDE bodies, 57 linked operands and one-bit controls, 6 slots, 11 literals")
    print("Selected instructions",records["instructions"])
    controls(args.fresh)


if __name__=="__main__":
    main()
