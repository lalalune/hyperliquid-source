"""Compare source coordinates of large leads to selected local licensed crate releases."""
import json
from pathlib import Path
import sys
import tomllib

from audit import HERE, DIGEST, check, digest, output

sys.path.insert(0, "research/work-items/RE-002-node115-data-objects")
# Load only the existing token checker using its path, avoiding this file's name.
import runpy
token_starts = runpy.run_path(sys.path[0]+"/versions.py")["token_starts"]

VERSIONS = {
    "alloy-trie": ["0.9.4", "0.9.5", "0.9.9"],
    "h2": ["0.3.26", "0.3.27", "0.4.11", "0.4.14"],
    "hyper": ["0.14.16", "0.14.29", "0.14.32"],
    "revm-inspector": ["21.0.3", "41.0.0", "43.0.3"],
    "revm-handler": ["20.0.3", "41.0.0", "43.0.3"],
    "revm-context": ["18.0.3", "41.0.0", "43.0.3"],
    "revm-context-interface": ["19.0.3", "41.0.0", "43.0.2"],
    "revm-interpreter": ["37.0.3", "41.0.0", "43.0.2"],
    "revm-bytecode": ["11.0.1", "41.0.0", "43.0.0"],
}
LEADS = {"0x433e7a0","0x4345480","0x151d0f0","0x2a66330","0x2a7c890","0x2b47cc0","0x430d990","0x141ff10"}


def fits(name, root, positions):
    package = tomllib.loads((root/"Cargo.toml").read_text())["package"]
    check(package["name"] == name and root.name == name+"-"+package["version"], root)
    sources, rejects = {}, {}
    for va, coords in positions.items():
        rejects[va] = []
        for loc in sorted(coords):
            suffix, line, col = loc.rsplit(":", 2)
            check(suffix.startswith("src/") and ".." not in suffix, suffix)
            if suffix not in sources:
                path = root/suffix
                sources[suffix] = path.read_bytes() if path.is_file() else b""
            lines = sources[suffix].decode().split("\n")
            if int(line) > len(lines) or not token_starts(lines[int(line)-1], int(col)):
                rejects[va].append(loc)
    return dict(license=package["license"],
                sources={p:digest(s) if s else None for p,s in sorted(sources.items())},
                rejected=rejects)


def main():
    packet = json.loads((HERE/"xrefs.json").read_text())
    check(packet["target"] == DIGEST, "node #115")
    out = {}
    for name, candidates in VERSIONS.items():
        positions = {}
        for row in packet["rows"]:
            va = row["start"]
            if va in LEADS:
                prefix = f"z_vendor/{name}/"
                sites = {p[len(prefix):] for _,_,p in row["locations"] if p.startswith(prefix)}
                if sites:
                    positions[va] = sites
        check(positions, name)
        results = {}
        for version in candidates:
            roots = list((Path.home()/".cargo/registry/src").glob("*/"+name+"-"+version))
            check(len(roots) == 1, f"requires one local source for {name} {version}")
            results[version] = fits(name, roots[0], positions)
        for va, sites in positions.items():
            print(va, name, len(sites), " ".join(f"{v}={len(sites)-len(r['rejected'][va])}"
                                                 for v,r in results.items()))
        out[name] = dict(counts={va: len(pos) for va,pos in positions.items()}, candidates=results)
    output("versions.json",json.dumps(dict(target=DIGEST,results=out),separators=(",",":"))+"\n")


if __name__ == "__main__":
    main()
