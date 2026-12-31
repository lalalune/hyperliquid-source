"""Register the .rodata and .data that bzip2-sys code in node #115 references: incs, the BZ2_decompress switch table,
BZ2_crc32Table, BZ2_rNums and the merged 8/16-byte constants.

Usage: python3 verify.py [--write]

Inputs are committed: node #115, the registry shards, and RE-002-node115-bzip2-c-link (linked-comparison.json, linked-tables.bin,
linked-data.bin, bound by that packet's MANIFEST), whose link of the seven libbzip2 1.0.8 units placed each table and resolved each
merged constant. This script checks every piece against #115 bytes, scans every rip-relative operand of the registered native-library
windows (capstone) to list which crates reference each piece, and checks that every bzip2-sys .rodata/.data target lands in a data
window, except the one loop-end sentinel SENTINELS names.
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
PRIOR = HERE.with_name("RE-002-node115-bzip2-c-link")
sys.path.insert(0, str(HERE.with_name("RE-002-node115-small-deps-inventory")))
import inventory as inv  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/data-windows/dep-native-libraries-bzip2-data.json"
SELF = "research/data-windows/dep-native-libraries-bzip2-data.json"
NATIVE = (0x5d0ed60, 0x63efd60)
CRATE = "bzip2-sys"
SECTIONS = ((".rodata", ".tables", "linked-tables.bin", (("incs", "blocksort.o", 56), ("BZ2_decompress", "decompress.o", 160))),
            (".data", ".data", "linked-data.bin", (("BZ2_crc32Table", "crctable.o", 1024), ("BZ2_rNums", "randtable.o", 2048))))
SENTINELS = {0x987ffc: "lea of incs - 4 at 0x6317322, only compared with a decremented pointer (loop end), never loaded"}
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
    tx = elf.get_section_by_name(".text")
    secs = {n: (elf.get_section_by_name(n).data(), elf.get_section_by_name(n)["sh_addr"]) for n in (".rodata", ".data")}
    return secs, tx.data(), tx["sh_addr"]


def prior():
    pins = dict(reversed(l.split("  ", 1)) for l in (PRIOR / "MANIFEST.sha256").read_text().splitlines())
    raws = {n: (PRIOR / n).read_bytes() for n in ("linked-comparison.json", "linked-tables.bin", "linked-data.bin")}
    for n, raw in raws.items():
        require(digest(raw) == pins[n], "prior %s bound by its MANIFEST" % n)
    return json.loads(raws["linked-comparison.json"]), raws, digest(raws["linked-comparison.json"])


def registered():
    out = []
    files = ["research/data-windows.json"] + sorted(REL(p) for p in (ROOT / "research/data-windows").glob("*.json"))
    for f in files:
        if f == SELF:
            continue
        for w in json.loads((ROOT / f).read_text()).get("data_windows", []):
            out.append((w["address"], w["address"] + w["size"], w["id"]))
    return sorted(out)


def pieces(link, raws):
    out = []
    for elf_sec, out_sec, blob_name, parts in SECTIONS:
        sec = link["sections"][out_sec]
        blob = raws[blob_name]
        require(len(blob) == sec["bytes"] == sum(p[2] for p in parts) and digest(blob) == sec["sha256"], "prior %s" % out_sec)
        off = 0
        for name, unit, size in parts:
            out.append(dict(va=sec["va"] + off, size=size, kind="table", name=name, unit=unit, section=elf_sec,
                            sha256=digest(blob[off:off + size])))
            off = off + size
    for hx, c in link["constants"].items():
        b = bytes.fromhex(hx)
        out.append(dict(va=c["va"], size=len(b), kind="merged constant", name=".rodata.cst%d" % len(b), section=".rodata",
                        sha256=digest(b), aligned_hits=c["aligned_hits"]))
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
    secs, text, tbase = node()
    link, raws, link_sha = prior()
    ps = pieces(link, raws)
    refs = references(text, tbase)
    taken = registered()
    for p in ps:
        d, base = secs[p["section"]]
        body = d[p["va"] - base:p["va"] - base + p["size"]]
        require(digest(body) == p["sha256"], "#115 bytes at %#x" % p["va"])
        p["hex"] = body.hex()
        users = sorted({c for t, s in refs.items() if p["va"] <= t < p["va"] + p["size"] for c in s})
        p["referencing_crates"] = sorted({c for c, _ in users})
        p["referencing_windows"] = len(users)
        p["already"] = [t[2] for t in taken if t[0] < p["va"] + p["size"] and p["va"] < t[1]]
    keep = [p for p in ps if not p["already"]]
    for a, b in zip(keep, keep[1:]):
        require(a["va"] + a["size"] <= b["va"], "pieces overlap")
    crate_targets = sorted(t for t, s in refs.items() if any(c == CRATE for c, _ in s) and any(b <= t < b + len(d) for d, b in secs.values()))
    windows = sorted(taken + [(p["va"], p["va"] + p["size"], "new") for p in keep])
    starts = [w[0] for w in windows]
    uncovered = []
    for t in crate_targets:
        if t in SENTINELS:
            continue
        i = bisect.bisect_right(starts, t) - 1
        if not any(windows[j][0] <= t < windows[j][1] for j in range(max(0, i - 64), i + 1)):
            uncovered.append(hex(t))
    return ps, keep, dict(target_sha256=TARGET, prior_linked_comparison_sha256=link_sha,
                          pieces=len(ps), sentinels={hex(k): v for k, v in SENTINELS.items()}, already_registered=[dict(va=hex(p["va"]), windows=p["already"]) for p in ps if p["already"]],
                          bzip2_targets=len(crate_targets), bzip2_uncovered_after=uncovered,
                          unreferenced_by_registered_native_code=[hex(p["va"]) for p in ps if not p["referencing_windows"]],
                          shared_with_other_crates=[dict(va=hex(p["va"]), crates=p["referencing_crates"]) for p in ps if p["referencing_crates"] not in ([], [CRATE])])


def outputs(ps, keep, summary):
    blob, rows = bytearray(), []
    for p in keep:
        p["offset"] = len(blob)
        blob.extend(bytes.fromhex(p["hex"]))
    summary["pool_bin_sha256"] = digest(bytes(blob))
    summary["registered"] = [{k: p[k] for k in ("va", "size", "kind", "name", "section", "hex", "offset", "referencing_crates", "referencing_windows")} for p in keep]
    for p in keep:
        body = bytes.fromhex(p["hex"])
        if p["kind"] == "table":
            label = "bzip2-sys 0.1.13 libbzip2 1.0.8 %s (%d B, %s)" % (p["name"], p["size"], p["unit"])
            basis = "Whole input section %s.%s of %s, placed by the RE-002-node115-bzip2-c-link LLD link; bytes compared" % (p["section"], p["name"], p["unit"])
        else:
            label = "bzip2-sys 0.1.13 libbzip2 1.0.8 merged %d-byte constant %#x" % (p["size"], p["va"])
            basis = ("One sh_entsize unit of .rodata.cst%d; address is the one the bzip2 c-link resolved (shortest span over %d aligned hits) "
                     "and that its raw-equal bzip2 linked code points at; bytes compared" % (p["size"], p["aligned_hits"] if "aligned_hits" in p else 0))
        rows.append(dict(id="node115-bzip2-data-%x" % p["va"], target="node115", component="foundation", dependency="native-libraries",
                         label=label + ("; also referenced by " + ", ".join(c for c in p["referencing_crates"] if c != CRATE) if [c for c in p["referencing_crates"] if c != CRATE] else ""),
                         section=p["section"], address=p["va"], size=p["size"], target_body_sha256=digest(body),
                         source=dict(path=REL(HERE / "pool.bin"), encoding="binary", offset=p["offset"], length=p["size"], body_sha256=digest(body)),
                         source_kind="GCC 13.3 libbzip2 1.0.8 (bzip2-sys 0.1.13) bytes from RE-002-node115-bzip2-c-link linked-tables.bin / linked-data.bin / linked-comparison.json (%s)" % p["kind"],
                         boundary_basis=basis, evidence=REL(HERE / "records.json")))
    return {HERE / "pool.bin": bytes(blob), HERE / "records.json": (json.dumps(summary, indent=1, sort_keys=True) + "\n").encode(),
            SHARD: (json.dumps(dict(schema_version=1, windows=[], data_windows=rows), indent=1, sort_keys=True) + "\n").encode()}


def check(write=False):
    ps, keep, summary = compute()
    require(not summary["bzip2_uncovered_after"], "bzip2 targets outside data windows: %s" % summary["bzip2_uncovered_after"])
    for path, raw in outputs(ps, keep, summary).items():
        if write:
            path.write_bytes(raw)
        else:
            require(path.read_bytes() == raw, "drift " + REL(path))
        print(digest(raw), REL(path))
    return dict(pieces=summary["pieces"], windows=len(keep), bytes=sum(p["size"] for p in keep),
                already_registered=len(summary["already_registered"]), bzip2_targets=summary["bzip2_targets"],
                unreferenced=len(summary["unreferenced_by_registered_native_code"]), shared=len(summary["shared_with_other_crates"]))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write", action="store_true")
    print(check(p.parse_args().write))
    print("OK")


if __name__ == "__main__":
    main()
