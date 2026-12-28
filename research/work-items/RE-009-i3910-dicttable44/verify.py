"""Validate #115 call paths and independently parse complete synthetic SSTs."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path

from trace44 import HERE, ROOT, TARGET, ZSTD, digest, encode, inspect, require
from fixtures44 import HASHES, verify_files

BASE = "c295616751a1ad74f1c2441cd8f9eb0902e19035"
SOURCES = "15b6b479a74fcd533fee68f165f08c21fa1f5e25d227e15238596ed6fb6c6c88"
NATIVE = "da7581e1515a92f9e8447d8a7c98bf5b6afb7a030afef5c38ce8f96cbde5a24a"
CODEC = "8a7f0432e8ed4d5243057a86009cdf7f39c71e62ac156391fb953c2d14aae3f1"
VENDOR = Path("src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb")


def provenance(native):
    files = (HERE/"sources.sha256").read_bytes()
    require(digest(files)==SOURCES,"source index")
    entries = [x.split("  ",1) for x in files.decode().splitlines()]
    require(len(entries)==30,"source count")
    for sha,path in entries:
        require(digest(Path(path).read_bytes())==sha,"source "+path)
    run = (HERE/"logs/native.log").read_bytes()
    build = (HERE/"logs/codec.log").read_bytes()
    repeat = (HERE/"logs/repeat.log").read_text(encoding="utf-8").splitlines()
    require(digest(run)==NATIVE and digest(build)==CODEC,"raw logs")
    log = run.decode().splitlines()
    for k in ["reference.cc","codec.sh","native.sh"]:
        require(f"{digest((HERE/k).read_bytes())}  {k}" in log,k)
    for sha,path in entries[:11]:
        require(f"{sha}  {Path(path).relative_to(VENDOR)}" in log,path)
    prior = (ROOT/"RE-009-i3910-blocks41/native.log").read_text(encoding="utf-8").splitlines()
    old = (ZSTD/"logs/native.log").read_text(encoding="utf-8").splitlines()
    libs = [line for line in log if line.endswith(".a")]
    require(len(libs)==6 and all(x in prior and x in old for x in libs),"library agreement")
    rows = build.decode().splitlines()
    src = [x for x in rows if "  lz4-sys-1.9.4/" in x]
    require(len(src)==4 and all(x in prior for x in src),"LZ4 1.9.4")
    zstd = [x for x in rows if "  zstd/lib/" in x or x.endswith("  libzstd.a")]
    require(len(zstd)==7 and all(x in old for x in zstd),"Zstd 1.5.6")
    require([x for x in log if x.startswith("codecs ")] ==
            ["codecs 10904 10506","codecs 11000 10600"],"codec versions")
    require([s.split()[0] for s in repeat[1:3]]==[NATIVE,NATIVE],"clean repeat")
    for path,sha in HASHES.items():
        k = Path(path).name
        require(log.count(f"{sha}  {k}")==2 and f"equal {k}" in log and
                f"{sha}  repeat/pinned-files/{k}" in repeat,"native comparison "+k)
        if native:
            for variant in ["pinned-files","current-files"]:
                require((native/variant/k).read_bytes()==(HERE/path).read_bytes(),"native "+variant+"/"+k)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--record",action="store_true",help="refresh this packet's records.json")
    parser.add_argument("--native",type=Path,help="directory created by native.sh")
    args = parser.parse_args()
    provenance(args.native)
    if args.native: print("PASS byte comparison of 10 fresh native result files")
    static = inspect()
    checks = verify_files()
    result = dict(base=BASE, target=TARGET, sources=SOURCES, native=NATIVE, codec=CODEC,
                  hashes=HASHES, tables=checks, static=static)
    f = HERE/"records.json"
    raw = encode(result)
    if args.record: f.write_bytes(raw)
    require(raw==f.read_bytes(),"records differ")
    bodies = static["bodies"]
    n = sum(r["size"] for r in bodies.values())
    bind = static["bindings"]
    print("PASS #115 Linux x86-64, static only",TARGET)
    print("PASS",len(bodies),"FDEs",n,"bytes",len(static["direct"]),"compiler edge checks",
          len(static["excerpts"]),"instructions")
    print("Prior overlap",len(static["overlap"]["fdes"]),"FDEs",len(static["overlap"]["calls"]),"calls")
    print("PASS",len(bind["aliases"]),"signed data operands",len(bind["relative"]),
          "ELF RELATIVE bindings",len(bind["strings"]),"initialized names")
    print("PASS four tags, six versions, both history states,",len(checks["positive"]),
          "complete SSTs,",checks["bytes"],"bytes")
    print("PASS negative controls by Open statuses (cache off, on)",checks["control_open_codes"])
    print("PASS",len(checks["special"]),"sequence and no-checksum tables",checks["records"],
          "native observations per codec pair")
    print("PASS independent compressed dictionary probe. Cache off 0 decodes, cache on 1 decode")
    print("PASS prior compiler evidence",dict(sorted(Counter(x["source"] for x in bodies.values()).items())))
    print("PASS records.json",digest(raw))


if __name__=="__main__":
    main()
