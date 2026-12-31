"""Register the .rodata that lz4-sys code in node #115 references: its three named tables and its merged 8/16-byte constants.

Usage: python3 verify.py [--write]

Inputs are committed: node #115, the registry shards, and RE-002-node115-lz4-source-link/linked-comparison.json (bound by that
packet's MANIFEST), whose rebuild placed lz4-sys 1.9.4 objects and recorded each table and merged-constant fragment it resolved.
This script checks every recorded piece against #115 bytes, scans every rip-relative operand of the registered native-library
windows (capstone) to list which crates reference each piece, and checks that every lz4-sys .rodata target lands in a data window.
"""
import argparse
import bisect
import hashlib
import json
import re
import sys
from io import BytesIO
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.with_name("RE-002-node115-lz4-source-link")
sys.path.insert(0, str(HERE.with_name("RE-002-node115-small-deps-inventory")))
import inventory as inv  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/data-windows/dep-native-libraries-lz4-rodata.json"
SELF = "research/data-windows/dep-native-libraries-lz4-rodata.json"
NATIVE = (0x5d0ed60, 0x63efd60)
REL = lambda p: p.relative_to(ROOT).as_posix()
digest = lambda b: hashlib.sha256(b).hexdigest()


def require(c, m):
    if not c:
        raise SystemExit("FAIL: " + m)


def node():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == TARGET, "target digest")
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(BytesIO(raw))
    ro, tx = elf.get_section_by_name(".rodata"), elf.get_section_by_name(".text")
    return ro.data(), ro["sh_addr"], tx.data(), tx["sh_addr"]


def prior():
    pins = dict(reversed(l.split("  ", 1)) for l in (PRIOR / "MANIFEST.sha256").read_text().splitlines())
    raw = (PRIOR / "linked-comparison.json").read_bytes()
    require(digest(raw) == pins["linked-comparison.json"], "prior linked-comparison.json bound by its MANIFEST")
    return json.loads(raw), digest(raw)


def registered():
    out = []
    files = ["research/data-windows.json"] + sorted(REL(p) for p in (ROOT / "research/data-windows").glob("*.json"))
    for f in files:
        if f == SELF:
            continue
        for w in json.loads((ROOT / f).read_text()).get("data_windows", []):
            out.append((w["address"], w["address"] + w["size"], w["id"]))
    return sorted(out)


def pieces(link):
    out = []
    for t in link["tables"]:
        out.append(dict(va=t["start"], size=t["bytes"], kind="table", name=t["section"], unit=t["unit"], sha256=t["sha256"]))
    for c in link["merge_classes"]:
        for f in c["fragments"]:
            b = bytes.fromhex(f["hex"])
            out.append(dict(va=f["va"], size=c["width"], kind="merged constant", name=".rodata.cst%d" % c["width"],
                            sha256=digest(b), aligned_hits=f["aligned_hits"]))
    return sorted(out, key=lambda p: p["va"])


def references(text, tbase):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rip = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+)\]")
    out = dict()
    for w in inv.windows():
        if not NATIVE[0] <= w[0] < NATIVE[1]:
            continue
        crate = inv.LABEL_CRATE.get(w[6], w[6])
        for addr, size, mnem, ops in md.disasm_lite(text[w[0] - tbase:w[1] - tbase], w[0]):
            m = rip.search(ops)
            if m:
                d = int(m.group(2), 16)
                t = addr + size + (d if m.group(1) == "+" else -d)
                out.setdefault(t, set()).add((crate, w[2]))
    return out


def compute():
    ro, rbase, text, tbase = node()
    link, link_sha = prior()
    ps = pieces(link)
    refs = references(text, tbase)
    taken = registered()
    for p in ps:
        body = ro[p["va"] - rbase:p["va"] - rbase + p["size"]]
        require(digest(body) == p["sha256"], "#115 bytes at %#x" % p["va"])
        p["hex"] = body.hex()
        users = sorted({c for t, s in refs.items() if p["va"] <= t < p["va"] + p["size"] for c in s})
        p["referencing_crates"] = sorted({c for c, _ in users})
        p["referencing_windows"] = len(users)
        p["already"] = [t[2] for t in taken if t[0] < p["va"] + p["size"] and p["va"] < t[1]]
    keep = [p for p in ps if not p["already"]]
    for a, b in zip(keep, keep[1:]):
        require(a["va"] + a["size"] <= b["va"], "pieces overlap")
    lz4_targets = sorted(t for t, s in refs.items() if any(c == "lz4-sys" for c, _ in s) and rbase <= t < rbase + len(ro))
    windows = sorted(taken + [(p["va"], p["va"] + p["size"], "new") for p in keep])
    starts = [w[0] for w in windows]
    uncovered = []
    for t in lz4_targets:
        i = bisect.bisect_right(starts, t) - 1
        if not any(windows[j][0] <= t < windows[j][1] for j in range(max(0, i - 64), i + 1)):
            uncovered.append(hex(t))
    return ps, keep, dict(target_sha256=TARGET, prior_linked_comparison_sha256=link_sha,
                          pieces=len(ps), already_registered=[dict(va=hex(p["va"]), windows=p["already"]) for p in ps if p["already"]],
                          lz4_rodata_targets=len(lz4_targets), lz4_rodata_uncovered_after=uncovered,
                          unreferenced_by_registered_native_code=[hex(p["va"]) for p in ps if not p["referencing_windows"]],
                          shared_with_other_crates=[dict(va=hex(p["va"]), crates=p["referencing_crates"]) for p in ps if p["referencing_crates"] not in ([], ["lz4-sys"])])


def outputs(ps, keep, summary):
    blob, rows = bytearray(), []
    for p in keep:
        p["offset"] = len(blob)
        blob.extend(bytes.fromhex(p["hex"]))
    summary["pool_bin_sha256"] = digest(bytes(blob))
    summary["registered"] = [{k: p[k] for k in ("va", "size", "kind", "name", "hex", "offset", "referencing_crates", "referencing_windows")} for p in keep]
    for p in keep:
        body = bytes.fromhex(p["hex"])
        if p["kind"] == "table":
            label = "lz4-sys 1.9.4 %s (%d B, %s)" % (p["name"].split(".")[2], p["size"], p["unit"].split("-")[-1])
            basis = "Whole named input section %s of %s, unique in #115 .rodata, placed by the lz4 source-link rebuild; bytes compared" % (p["name"], p["unit"])
        else:
            label = "lz4-sys 1.9.4 merged %d-byte constant %#x" % (p["size"], p["va"])
            basis = ("One sh_entsize unit of .rodata.cst%d; address is the one the lz4 source-link rebuild resolved (shortest span over %d aligned hits) "
                     "and that its raw-equal lz4 text fixups point at; bytes compared" % (p["size"], p["aligned_hits"] if "aligned_hits" in p else 0))
        rows.append(dict(id="node115-lz4-rodata-%x" % p["va"], target="node115", component="foundation", dependency="native-libraries",
                         label=label + ("; also referenced by " + ", ".join(c for c in p["referencing_crates"] if c != "lz4-sys") if [c for c in p["referencing_crates"] if c != "lz4-sys"] else ""),
                         section=".rodata", address=p["va"], size=p["size"], target_body_sha256=digest(body),
                         source=dict(path=REL(HERE / "pool.bin"), encoding="binary", offset=p["offset"], length=p["size"], body_sha256=digest(body)),
                         source_kind="GCC lz4-sys 1.9.4 object bytes recorded by RE-002-node115-lz4-source-link linked-comparison.json (%s)" % p["kind"],
                         boundary_basis=basis, evidence=REL(HERE / "records.json")))
    return {HERE / "pool.bin": bytes(blob), HERE / "records.json": (json.dumps(summary, indent=1, sort_keys=True) + "\n").encode(),
            SHARD: (json.dumps(dict(schema_version=1, windows=[], data_windows=rows), indent=1, sort_keys=True) + "\n").encode()}


def check(write=False):
    ps, keep, summary = compute()
    require(not summary["lz4_rodata_uncovered_after"], "lz4 .rodata targets outside data windows: %s" % summary["lz4_rodata_uncovered_after"])
    for path, raw in outputs(ps, keep, summary).items():
        if write:
            path.write_bytes(raw)
        else:
            require(path.read_bytes() == raw, "drift " + REL(path))
        print(digest(raw), REL(path))
    return dict(pieces=summary["pieces"], windows=len(keep), bytes=sum(p["size"] for p in keep),
                already_registered=len(summary["already_registered"]), lz4_rodata_targets=summary["lz4_rodata_targets"],
                unreferenced=len(summary["unreferenced_by_registered_native_code"]), shared=len(summary["shared_with_other_crates"]))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write", action="store_true")
    print(check(p.parse_args().write))
    print("OK")


if __name__ == "__main__":
    main()
