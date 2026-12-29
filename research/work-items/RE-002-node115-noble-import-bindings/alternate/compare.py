"""Compare two signed Noble package snapshots against node #115's static ELF requirements."""
import argparse
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import re
import sys
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET.parent))
import rebuild

elf = rebuild.closure
INRELEASE = "ae728a8f985fbee6f6c7d8b9403f5f2de6e9be188b8dc4e57ccf4c767a39ff76"
INDEX = "7f0cc46885683e86cf2f5609f8212d51564eb1d8ae42d7473b393ec4d786bca6"
NAMES = ("base-files", "libc6", "libgcc-s1", "libstdc++6", "libssl3t64")


def alternate_set(directory, keyring):
    release_path = directory/"updates.InRelease"
    release = release_path.read_bytes()
    elf.require(elf.digest(release) == INRELEASE, "alternate InRelease pin")
    status = elf.run(["gpgv", "--status-fd", "1", "--keyring", str(keyring), str(release_path)]).decode()
    elf.require(elf.SIGNER in re.findall(r"^\[GNUPG:\] VALIDSIG ([0-9A-F]+) ", status, re.M), "Ubuntu signer")
    elf.require(re.search(rb"^Suite: noble-updates$", release, re.M) and
                re.search(rb"^Codename: noble$", release, re.M), "signed suite")
    hashes, = re.findall(rb"^SHA256:\n((?: [^\n]+\n)+)", release, re.M)
    (idx_sha, length), = [(r.split()[0], int(r.split()[1])) for r in hashes.decode().splitlines()
                          if r.split()[-1] == elf.INDEX]
    compressed = (directory/"updates.Packages.xz").read_bytes()
    elf.require(idx_sha == INDEX == elf.digest(compressed) and len(compressed) == length, "signed index")
    records = lzma.decompress(compressed).decode().split("\n\n")
    packages, files, links = {}, {}, {}
    for name in NAMES:
        record, = [r for r in records if r.startswith(f"Package: {name}\n")]
        fields = dict(line.split(": ", 1) for line in record.splitlines() if not line.startswith(" ") and ": " in line)
        elf.require(fields["Architecture"] == "amd64", "amd64 package")
        path = directory/(name+".deb")
        if not path.exists():
            path = directory/PurePosixPath(fields["Filename"]).name
        data = path.read_bytes()
        elf.require(elf.digest(data) == fields["SHA256"] and len(data) == int(fields["Size"]), "signed package digest")
        packages[name] = {k:fields[k] for k in ("Version","Filename","SHA256","Size")}
        member, = [s for s in elf.run(["ar","t",str(path)]).decode().splitlines() if s.startswith("data.tar.")]
        packed = elf.run(["ar","p",str(path),member])
        if member.endswith(".zst"):
            packed = elf.run(["zstd","-qdc"],packed)
        with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
            for entry in tar:
                absolute = "/" + entry.name.removeprefix("./")
                if entry.issym():
                    links[absolute] = (name,entry.linkname)
                elif entry.isfile() and ".so" in PurePosixPath(absolute).name:
                    payload = tar.extractfile(entry).read()
                    if payload.startswith(b"\x7fELF"):
                        files[absolute] = (name,payload)
    return INDEX, packages, files, links


def measure(label, package_set, root, node, interp):
    index, packages, files, links = package_set
    directory = root/label
    directory.mkdir()
    providers = {}
    exports = {}
    graph = {"node115":node}
    queue = ["node115"]
    for caller in queue:
        for owner in graph[caller]["needed"]:
            if owner in providers:
                continue
            candidates = [(base+"/"+owner, elf.resolve(base+"/"+owner,files,links)) for base in elf.LIBDIRS]
            found = [(path,v) for path,v in candidates if v]
            elf.require(found and len({v[0] for _,v in found}) == 1, f"single provider for {owner}")
            path,(final,trail) = found[0]
            package, payload = files[final]
            local = directory/owner
            local.write_bytes(payload)
            info = elf.inspect(local)
            elf.require(info["soname"] == [owner], "expected SONAME")
            providers[owner] = {"lookup":path,"member":final,"links":trail,"package":package,"sha256":elf.digest(payload)}
            defs = {}
            for _, name, value, kind, binding, vis, section in rebuild.symbols(local):
                if section != "UND" and binding in {"GLOBAL","WEAK","UNIQUE"} and vis in {"PROTECTED","DEFAULT"}:
                    elf.require(defs.setdefault(name,(value,kind)) == (value,kind), "ambiguous symbol definition")
            exports[owner] = defs
            graph[owner] = info
            queue.append(owner)
    target, trail = elf.resolve(interp, files, links)
    elf.require(target==providers[PurePosixPath(interp).name]["member"], "PT_INTERP and DT_NEEDED agree")
    interpreter = {"requested":interp,"member":target,"symlinks":trail}
    edges = []
    requested = {}
    missing = []
    weak = {}
    for caller, info in graph.items():
        if info["plain"]:
            elf.require(all(binding=="WEAK" for binding,_ in info["plain"]), "unversioned strong import")
            weak[caller] = sorted(name for _,name in info["plain"])
        for soname in info["needed"]:
            required = sorted(name+"@"+version for owner,name,version in info["imports"] if owner==soname)
            requested[caller,soname] = set(required)
            nodes = sorted(v for owner,v in info["versions"] if owner==soname)
            absent_symbols = sorted(set(required) - graph[soname]["exports"])
            absent_nodes = sorted(set(nodes) - graph[soname]["defs"])
            edge = {"caller":caller,"provider":soname,"symbol_count":len(required),"version_nodes":nodes,
                    "symbol_list_sha256":elf.digest("\n".join(required).encode()),"missing_nodes":absent_nodes,
                    "missing_symbols":absent_symbols}
            edges.append(edge)
            if absent_symbols or absent_nodes:
                missing.append(edge)
    elf.require(not missing, f"unresolved static dependencies for {label}: {missing}")
    bundle = directory/"providers.tar"
    rebuild.archive(files,links,providers,interpreter,bundle)
    return {"package_index_sha256":index,"packages":packages,"providers":providers,"edges":edges,
            "interpreter":interpreter,"unversioned_weak":weak,"archive_sha256":elf.digest(bundle.read_bytes()),
            "archive_bytes":bundle.stat().st_size}, exports, requested, bundle


def main(args, scratch):
    elf.require(elf.digest(elf.TARGET.read_bytes())==elf.NODE_SHA, "node #115 digest")
    node = elf.inspect(elf.TARGET)
    interp, = re.findall(r"Requesting program interpreter: ([^\]]+)",
                         elf.run(["readelf", "-Wl", str(elf.TARGET)]).decode())
    keyring = args.keyring.resolve()
    before, base_defs, base_requests, _ = measure("release", elf.package_set("noble",args.cache,keyring,False),
                                   scratch, node, interp)
    after, alt_defs, alt_requests, bundle = measure("updates",alternate_set(args.alternate,keyring),scratch,node,interp)
    previous = json.loads((rebuild.PREVIOUS/"evidence.json").read_text(encoding="utf-8"))["suites"]["noble"]
    baseline = json.loads((PACKET.parent/"bindings.json").read_text(encoding="utf-8"))
    elf.require(before["packages"] == previous["packages"] and before["edges"] == previous["edges"] and
                before["archive_sha256"] == baseline["bundle_sha256"], "baseline signed-package replay")
    pair = {}
    for owner, row in before["providers"].items():
        original = row["sha256"]
        alt = after["providers"][owner]["sha256"]
        elf.require(original == baseline["provider_sha256"][owner], "baseline DSO identity")
        pair[owner] = {"release_sha256":original, "updates_sha256":alt, "identical":original==alt}
    old = {(r["provider"],r["name"]):r for r in baseline["bindings"]}
    actual = {(owner,name+"@"+ver) for owner,name,ver in node["imports"]}
    elf.require(old.keys()==actual and len(actual)==498, "target import requirements")
    bound = []
    for key in sorted(actual):
        owner,name = key
        base_value,base_type = base_defs[owner][name]
        value,kind = alt_defs[owner][name]
        elf.require(base_type==old[key]["symbol_type"] and base_value==int(old[key]["provider_st_value"],16),
                    "baseline named binding")
        bound.append({"owner":owner,"name":name,"dynsym_index":old[key]["index"],
                      "release_type":base_type,"updates_type":kind,"release_st_value":hex(base_value),
                      "updates_st_value":hex(value),"relocation_sites":len(old[key]["sites"])})
    # Keep strong incompatibility controls close to the static compatibility comparison.
    openssl = next(r for r in bound if r["owner"]=="libssl.so.3" and r["name"].startswith("SSL_"))
    checks = {"wrong_owner_rejected":openssl["name"] not in alt_defs["libc.so.6"],
              "wrong_version_rejected":openssl["name"]+".unknown" not in alt_defs["libssl.so.3"],
              "release_pin_rejects_updated_libc":before["packages"]["libc6"]["SHA256"] != after["packages"]["libc6"]["SHA256"]}
    elf.require(all(checks.values()), "counterexamples")
    elf.require(before["archive_sha256"] != after["archive_sha256"] and any(not p["identical"] for p in pair.values()),
                "distinct runtime candidate")
    summary = {}
    for label,candidate in (("release",before),("updates",after)):
        direct = [e for e in candidate["edges"] if e["caller"]=="node115"]
        others = [e for e in candidate["edges"] if e["caller"]!="node115"]
        summary[label] = {"direct_edges":len(direct),"direct_versioned_imports":sum(e["symbol_count"] for e in direct),
                          "transitive_edges":len(others),"transitive_versioned_imports":sum(e["symbol_count"] for e in others),
                          "missing_version_nodes":sum(len(e["missing_nodes"]) for e in candidate["edges"]),
                          "missing_versioned_symbols":sum(len(e["missing_symbols"]) for e in candidate["edges"])}
    changes = []
    for key in sorted(set(base_requests) | set(alt_requests)):
        base_edge = base_requests.get(key,set())
        alt_edge = alt_requests.get(key,set())
        if base_edge != alt_edge:
            changes.append({"caller":key[0],"provider":key[1],"release_only":sorted(base_edge-alt_edge),
                            "updates_only":sorted(alt_edge-base_edge)})
    if args.bundle:
        args.bundle.write_bytes(bundle.read_bytes())
    return {"target_sha256":elf.NODE_SHA,"signer_fingerprint":elf.SIGNER,"release_inrelease_sha256":elf.RELEASES["noble"],
            "updates_inrelease_sha256":INRELEASE,"summary":summary,"provider_pairs":pair,"candidates":{"release":before,"updates":after},
            "versioned_requirements_changed":changes, "direct_bindings":bound, "direct_symbol_type_changes":sum(r["release_type"]!=r["updates_type"] for r in bound),
            "direct_symbol_value_changes":sum(r["release_st_value"]!=r["updates_st_value"] for r in bound),
            "direct_relocation_sites":sum(r["relocation_sites"] for r in bound),"rejection_controls":checks}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache",type=Path,required=True,help="directory containing baseline noble/")
    parser.add_argument("--alternate",type=Path,required=True,help="directory containing signed snapshot index and .debs")
    parser.add_argument("--keyring",type=Path,required=True)
    parser.add_argument("--bundle",type=Path,help="optional alternate provider archive output")
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        report=main(args,Path(tmp))
    print(json.dumps(report,indent=2,sort_keys=True))
