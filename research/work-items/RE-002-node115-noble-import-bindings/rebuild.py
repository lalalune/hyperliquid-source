"""Map #115 versioned relocations to a reproducible, static Noble DSO bundle."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
PREVIOUS = PACKET.parent / "RE-002-node115-ubuntu-runtime-closure"
spec = importlib.util.spec_from_file_location("noble_closure", PREVIOUS / "verify.py")
closure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(closure)
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections


def symbols(path):
    for line in closure.run(["readelf", "-W", "--dyn-syms", str(path)]).decode().splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(":") and fields[0][:-1].isdigit():
            index, value, size, kind, binding, visibility, section, name = fields[:8]
            yield int(index[:-1]), name.replace("@@", "@"), int(value, 16), kind, binding, visibility, section


def archive(files, links, providers, interp, out):
    contents = {}
    symlinks = {}
    for record in providers.values():
        path = record["member"]
        data = files[path][1]
        closure.require(closure.digest(data) == record["sha256"], "provider payload changed")
        contents[path] = data
        for link, owner, dest in record["links"]:
            closure.require(links[link] == (owner, dest), "wrong SONAME link")
            symlinks[link] = dest
    for link, owner, dest in interp["symlinks"]:
        closure.require(links[link] == (owner, dest), "wrong interpreter link")
        symlinks[link] = dest
    with tarfile.open(out, "w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(set(contents) | set(symlinks)):
            entry = tarfile.TarInfo(path.lstrip("/"))
            if path in contents:
                entry.size = len(contents[path])
                entry.mode = 0o755
                tar.addfile(entry, io.BytesIO(contents[path]))
            else:
                entry.type = tarfile.SYMTYPE
                entry.linkname = symlinks[path]
                entry.mode = 0o777
                tar.addfile(entry)
    return contents


def audit(args, scratch):
    image = closure.TARGET.read_bytes()
    closure.require(closure.digest(image) == closure.NODE_SHA, "wrong target ELF")
    suite = json.loads((PREVIOUS / "evidence.json").read_bytes())["suites"]["noble"]
    _, packages, files, links = closure.package_set("noble", args.cache, args.keyring.resolve(), args.fetch)
    closure.require(packages == suite["packages"], "package pins changed")
    bundle = scratch / "node115-noble-providers.tar"
    contents = archive(files, links, suite["providers"], suite["interpreter"], bundle)
    candidates = {}
    for provider, record in suite["providers"].items():
        path = scratch / provider
        path.write_bytes(contents[record["member"]])
        defs = {}
        for _, name, value, kind, binding, vis, section in symbols(path):
            if section != "UND" and binding in {"GLOBAL", "WEAK", "UNIQUE"} and vis in {"DEFAULT", "PROTECTED"}:
                if name in defs and defs[name] != (value, kind):
                    raise ValueError(f"ambiguous export {provider} {name}")
                defs[name] = value, kind
        candidates[provider] = defs

    owners = {}
    for owner, name, version in closure.inspect(closure.TARGET)["imports"]:
        key = name + "@" + version
        closure.require(key not in owners, "ambiguous requested name and version")
        owners[key] = owner
    undefined = {index: (name, binding) for index, name, _, _, binding, _, section
                 in symbols(closure.TARGET) if section == "UND"}
    uses = defaultdict(list)
    kinds = {1: "R_X86_64_64", 6: "R_X86_64_GLOB_DAT", 7: "R_X86_64_JUMP_SLOT",
             18: "R_X86_64_TPOFF64"}
    for section in sections(image):
        if section["name"] not in {".rela.dyn", ".rela.plt"}:
            continue
        payload = image[section["offset"]:section["offset"] + section["size"]]
        for slot, info, addend in struct.iter_unpack("<QQq", payload):
            index, code = info >> 32, info & 0xffffffff
            if index in undefined:
                uses[index].append([hex(slot), kinds[code], addend])
    rows, weak = [], []
    for index, (name, binding) in sorted(undefined.items()):
        if name not in owners:
            closure.require(binding == "WEAK" and "@" not in name, "unaccounted strong import")
            weak.append({"name": name, "sites": uses[index]})
            continue
        owner = owners[name]
        value, kind = candidates[owner][name]
        rows.append({"name": name, "index": index, "provider": owner, "symbol_type": kind,
                     "provider_st_value": hex(value), "sites": uses[index]})
    closure.require({r["name"] for r in rows} == set(owners), "missing versioned import")
    openssl = next(r for r in rows if r["provider"] == "libssl.so.3" and r["name"].startswith("SSL_"))
    closure.require(openssl["name"] not in candidates["libc.so.6"], "wrong provider control")
    closure.require(openssl["name"]+"-changed" not in candidates["libssl.so.3"], "wrong version control")
    changed = dict(links)
    changed.pop("/lib64")
    closure.require(closure.resolve(suite["interpreter"]["requested"], files, changed) is None,
                    "missing interpreter alias control")
    report = {"target_sha256": closure.NODE_SHA, "suite": "noble",
              "package_sha256": {n: p["SHA256"] for n,p in packages.items()},
              "provider_sha256": {n: p["sha256"] for n,p in suite["providers"].items()},
              "bundle_sha256": closure.digest(bundle.read_bytes()), "bundle_bytes": bundle.stat().st_size,
              "versioned_imports": len(rows), "versioned_relocation_sites": sum(len(r["sites"]) for r in rows),
              "by_type": dict(Counter(r["symbol_type"] for r in rows)),
              "unversioned_weak": weak, "bindings": rows}
    if args.bundle:
        args.bundle.write_bytes(bundle.read_bytes())
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--keyring", type=Path, required=True)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--bundle", type=Path, help="write the seven unmodified provider files and loader aliases as a tar archive")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        report = audit(args, Path(tmp))
    if args.check:
        closure.require((PACKET / "bindings.json").read_text(encoding="utf-8") == report, "binding replay differs")
        print("Signed package payloads, ELF symbol bindings, tar hash and three rejection controls verified")
    else:
        sys.stdout.write(report)
