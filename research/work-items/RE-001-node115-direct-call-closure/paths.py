"""RE-001: source-path classes of the direct-call closure targets (panic Location strings).

For every target in targets.json, decode RIP-relative memory operands with Capstone. An
operand that points at a .data.rel.ro slot carrying an R_X86_64_RELATIVE relocation is read
as a core::panic::Location prefix (&str pointer from the relocation addend, length from the
next 8 section bytes). Strings ending in .rs are kept. Path classes:
  std          /rustc/<hash>/...
  vendored     .../code_Mainnet/z_vendor/..., ~/.cargo/..., /rust/deps/...
  fork         z_forks/... (relative or under code_Mainnet)
  first-party  any other relative path (l1/src, base/src, node/src, ...) or code_Mainnet/<crate>
A Location names the source of inlined code, so a vendored or std path does not prove the
function itself is dependency code, and a first-party path shows only that first-party code
was inlined into it. Classes are evidence for ownership review, not ownership.
"""
import argparse, collections, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import closure  # noqa: E402
import capstone  # noqa: E402


def sections(data):
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    hdr = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    names = hdr[shstrndx][4]
    out = {}
    for h in hdr:
        out[data[names + h[0]:data.index(bytes(1), names + h[0])].decode()] = h
    return out


def path_class(p):
    if p.startswith("/rustc/"):
        return "std"
    q = p.split("code_Mainnet/", 1)[1] if "code_Mainnet/" in p else p
    if "/.cargo/" in p or q.startswith("z_vendor/") or p.startswith("/rust/deps/"):
        return "vendored"
    if q.startswith("z_forks/"):
        return "fork"
    if p.startswith("/"):
        return "other-absolute"
    return "first-party"


def label(classes):
    for c, name in (("first-party", "first-party-path"), ("vendored", "vendored-path"), ("fork", "fork-path"),
                    ("other-absolute", "other-absolute-path"), ("std", "std-path-only")):
        if c in classes:
            return name
    return "no-location-path"


def build():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    secs = sections(data)
    text, relro, rela = secs[".text"], secs[".data.rel.ro"], secs[".rela.dyn"]
    relative = {}
    for o in range(rela[4], rela[4] + rela[5], 24):
        off, info, addend = struct.unpack_from("<QQq", data, o)
        if info & 0xFFFFFFFF == 8:
            relative[off] = addend
    loaded = [h for h in secs.values() if h[3] and h[1] != 8]

    def read(va, n):
        for h in loaded:
            if h[3] <= va and va + n <= h[3] + h[5]:
                return data[h[4] + va - h[3]:h[4] + va - h[3] + n]
        return None

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows = json.loads((HERE / "targets.json").read_text())
    out = []
    for r in rows:
        va = int(r["va"], 16)
        code = data[text[4] + va - text[3]:text[4] + va - text[3] + r["size"]]
        paths = set()
        for i in md.disasm(code, va):
            for op in i.operands:
                if op.type != capstone.x86.X86_OP_MEM or op.mem.base != capstone.x86.X86_REG_RIP:
                    continue
                slot = i.address + i.size + op.mem.disp
                if not (relro[3] <= slot < relro[3] + relro[5]) or slot not in relative:
                    continue
                length = struct.unpack("<Q", read(slot + 8, 8))[0]
                raw = read(relative[slot], length) if 0 < length < 512 else None
                try:
                    s = raw.decode() if raw else ""
                except UnicodeDecodeError:
                    s = ""
                if s.endswith(".rs"):
                    paths.add(s)
        classes = sorted({path_class(p) for p in paths})
        out.append({"va": r["va"], "sole_component": r["sole_component"], "paths": sorted(paths),
                    "path_classes": classes, "label": label(classes)})
    per = collections.defaultdict(collections.Counter)
    for r in out:
        key = r["sole_component"] or "(several components or uncompared callers)"
        per[key][r["label"]] += 1
        per["all targets"][r["label"]] += 1
        if r["sole_component"]:
            per["all sole-component targets"][r["label"]] += 1
    summary = {k: dict(sorted(v.items())) for k, v in sorted(per.items())}
    return summary, out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    summary, rows = build()
    blob = (json.dumps({"by_sole_component": summary, "targets": rows}, indent=1, sort_keys=True) + chr(10)).encode()
    if a.write:
        (HERE / "paths.json").write_bytes(blob)
        print("written")
        return
    if (HERE / "paths.json").read_bytes() != blob:
        sys.exit("mismatch: paths.json")
    print("paths.py: OK", summary["all sole-component targets"])


if __name__ == "__main__":
    main()
