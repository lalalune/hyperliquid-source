#!/usr/bin/env python3
"""Split the 69 registry-only callees of the dex-registry scope closure by body evidence.

Each pinned closure row (RE-007-node115-dex-registry-scope-closure/scope.json, registry_only) gets one class:
  registry          body names a registry type (newtype shim string) or is a reviewed registry reader/check
  registry-location only first-party Location is l1/dex_registry (may be an inlined PerpDexes/Clearinghouses get)
  other             first-party Locations of another component only (components.json patterns)
  dependency        library Locations only, or none: a std/serde/rmp generic instantiated for registry types
  undecided         reviewed rows the evidence does not settle

verify.py            derive again and compare with split.json
verify.py --write    replace split.json
"""
import fnmatch, importlib.util, json, re, sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "dexreg_scope_closure", HERE.parent / "RE-007-node115-dex-registry-scope-closure/verify.py")
SC = importlib.util.module_from_spec(_spec)
_argv, sys.argv = sys.argv, ["verify.py"]
_spec.loader.exec_module(SC)
sys.argv = _argv
L = SC.LEDGER
ROOT = L.ROOT

REGISTRY_TYPES = ("Hip3Deployer",)
REVIEWED = {
    0x1865570: ("registry", "MainOrHip3 reader; RE-001 owners: proved own-type MainOrHip3 (reviewed); only caller codec 0x1c31270"),
    0x2fec920: ("registry", "MainOrHip3 reader; RE-001 owners: proved own-type MainOrHip3 (reviewed); only caller any_inner 0x33900c0"),
    0x48398b0: ("registry", "MainOrHip3 reader; RE-001 owners: proved own-type MainOrHip3 (reviewed); only caller codec 0x4ae7bd0"),
    0x3c48b40: ("registry", "deploy checks: field name deployer; messages on deployer trading fee share, existing perp asset name, szDecimals (one, token full name, could be spot deploy); callers are the 3 registry request-forward windows"),
    0x44ad030: ("undecided", "only std once.rs Location; callers are the parked tag-52 vault lookup group; RE-001 owners lists vaults inventory"),
}


def components():
    doc = json.loads((ROOT / "research/components.json").read_text())
    return [(c["id"], p) for c in doc["components"] for p in c["patterns"]]


PATTERNS = components()


def component_of(path):
    p = re.sub(r"^(l1|base)/src/", r"\1/", path)
    hits = [cid for cid, pat in PATTERNS if fnmatch.fnmatch(p, pat)]
    return hits[0] if hits else None


def crate_of(path):
    m = re.search(r"z_vendor/([A-Za-z0-9_.-]+)/src/", path) or re.search(r"/library/([a-z_]+)/src/", path)
    return re.sub(r"-[0-9][0-9.]*$", "", m.group(1)).replace("_", "-") if m else None


def body(a):
    return L.NODE[L.offset(a):L.offset(a) + L.END[a] - a]


def masked(a):
    b = bytearray(body(a))
    for i in L.CS.disasm(bytes(b), a):
        if i.disp_size == 4 and any(o.type == L.MEM and o.mem.base == L.x86.X86_REG_RIP for o in i.operands):
            k = i.address - a + i.disp_offset
            b[k:k + 4] = bytes(4)
        if (i.mnemonic == "call" or i.mnemonic.startswith("j")) and i.imm_size == 4:
            k = i.address - a + i.imm_offset
            b[k:k + 4] = bytes(4)
    return bytes(b)


def type_string(a):
    """lea rdx,[rip+s]; mov ecx,n; jmp: the exact n-byte name a serde newtype shim passes."""
    ins = list(L.CS.disasm(body(a), a))
    if len(ins) == 3 and ins[0].mnemonic == "lea" and ins[1].mnemonic == "mov" and ins[2].mnemonic == "jmp":
        s = ins[0].address + ins[0].size + ins[0].operands[1].mem.disp
        n = ins[1].operands[1].imm
        return L.NODE[L.offset(s):L.offset(s) + n].decode("latin1")
    return None


def derive():
    closure = json.loads((HERE.parent / "RE-007-node115-dex-registry-scope-closure/scope.json").read_text())
    rows = [r for r in closure["closure"] if r["registry_only"]]
    _, files = L.scan()
    sizes = {r["end"] - r["start"] for r in rows}
    by_size = defaultdict(list)
    for a, e in L.END.items():
        if e - a in sizes:
            by_size[e - a].append(a)
    cache = {}

    def m(a):
        if a not in cache:
            cache[a] = masked(a)
        return cache[a]
    out = []
    for r in sorted(rows, key=lambda r: r["start"]):
        a = r["start"]
        locs = sorted({f for _, f in files.get(a, ())})
        fp = sorted({component_of(f) or "first-party:?" for f in locs if L.first_party(f)})
        crates = sorted({crate_of(f) or "?" for f in locs if not L.first_party(f)})
        copies = sorted(x for x in by_size[r["end"] - a] if x != a and m(x) == m(a))
        ts = type_string(a)
        owner = None
        if a in REVIEWED:
            cls, why = REVIEWED[a]
        elif ts in REGISTRY_TYPES:
            cls, why = "registry", "serde newtype shim naming registry type %s" % ts
        elif "dex-registry" in fp:
            cls, why = "registry-location", "first-party Locations " + ", ".join(fp)
        elif fp:
            others = [c for c in fp if c != "foundation"] or fp
            cls, owner, why = "other", others[0], "first-party Locations of " + ", ".join(fp)
        else:
            cls = "dependency"
            why = ("library Locations of " + ", ".join(crates)) if crates else "no Location, no registry name: generic instance"
        out.append(dict(start=a, end=r["end"], cls=cls, owner=owner, why=why,
                        locations=locs, type_string=ts, names=r["names"], copies=copies))
    summary = defaultdict(lambda: [0, 0])
    for o in out:
        summary[o["cls"]][0] += 1
        summary[o["cls"]][1] += o["end"] - o["start"]
    base = closure["summary"]["lower_bound"]
    reg = summary["registry"][0]
    bounds = [base + reg, base + reg + summary["registry-location"][0] + summary["undecided"][0]]
    return dict(target_sha256=L.SHA, closure_lower_bound=base, summary=dict(sorted(summary.items())),
                total_function_windows_bounds=bounds, rows=out)


def main():
    doc = derive()
    for k, v in doc["summary"].items():
        print(k, v)
    print("total_function_windows_bounds", doc["total_function_windows_bounds"])
    for o in doc["rows"]:
        print("%s %5d %-17s %s" % (hex(o["start"]), o["end"] - o["start"], o["cls"], o["why"][:90]))
    path = HERE / "split.json"
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        path.write_text(text)
        print("wrote split.json")
        return 0
    if json.loads(path.read_text()) != json.loads(text):
        print("FAIL: split.json differs from the derivation")
        return 1
    print("PASS: split.json reproduces")
    return 0


if __name__ == "__main__":
    sys.exit(main())
