"""RE-001 #3914. Static comparison of the (address, deadline) tree insertion on #115."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-001-agent-approve-3be8990"
spec = importlib.util.spec_from_file_location("approval", BASE / "census.py")
approval = importlib.util.module_from_spec(spec)
spec.loader.exec_module(approval)
from byte_progress import compare, digest, require

spec = importlib.util.spec_from_file_location("pending", HERE / "checklink.py")
pending = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pending)

Image, dest = approval.Image, approval.dest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-i3914-agent-tree-"
START, END, CHILD = 0x3900d60, 0x3900ee5, 0x370cdc0
SIZE = END - START
CALLERS = [0x3be7809, 0x3be7d58, 0x3be8195, 0x3be8ce8]


def frame(img, start, size):
    if size <= 0:
        raise ValueError("frame size must be positive")
    f, = [f for f in img.fdes if f["start"] == start]
    text = img.elf.get_section_by_name(".text")
    require(text["sh_addr"] <= start and f["end"] == start+size <= text["sh_addr"]+text["sh_size"], "extent")
    for key in ("fde", "cie"):
        at = f[key]
        f[key+"_hex"] = img.read(at, 4 + int.from_bytes(img.read(at, 4), "little")).hex()
    return f


def check_calls(code, base, slot, child):
    require(code[0x43:0x46] == bytes.fromhex("4c8b25") and dest(code, base, 0x46) == slot, "memcmp slot")
    require(code[0x7d:0x82] == bytes.fromhex("ba14000000") and
            code[0x85:0x88] == bytes.fromhex("41ffd4"), "memcmp width or register")
    require(code[0x165] == 0xe8 and dest(code, base, 0x166) == child, "vacant insertion")


def memcmp(img, slot):
    r, = [r for r in img.elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == slot]
    require(r["r_info_type"] == 6 and
            img.elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "memcmp", "import")


def helpers(node, probe, linked, child):
    pairs = {CHILD: child}
    for entry in [linked, linked["parent"]]:
        for row in entry["relocations"]:
            if not row.get("symbol_size"):
                continue
            t = int(row.get("target_helper", row["target_va"]), 16)
            a = int(row.get("probe_helper", row["probe_va"]), 16)
            require(pairs.setdefault(t, a) == a, "shared helper")
    require(len(pairs) == len(set(pairs.values())) == 21, "endpoint count")
    rels = list(probe.elf.get_section_by_name(".rela.text").iter_relocations())
    lengths = [{f["start"]: f["end"] - f["start"] for f in img.fdes} for img in (node, probe)]
    summary = []
    for t, a in sorted(pairs.items()):
        if t in (START, pending.START):
            continue
        n, m = lengths[0][t], lengths[1][a]
        result = dict(target=hex(t), probe=hex(a), target_size=n, probe_size=m)
        if n == m:
            rows = [dict(offset=r["r_offset"]-a, width=4, type=r["r_info_type"], addend=r["r_addend"])
                    for r in rels if a <= r["r_offset"] < a+m]
            require(all(r["type"] in (2, 4, 9) for r in rows), "helper rel32")
            b, x = probe.read(a, m), node.read(t, n)
            comparison = compare(b, x, rows)
            require(comparison["relocation_qualified"], "helper comparison")
            result.update(fields=rows, comparison=comparison, target_sha256=digest(x), probe_sha256=digest(b))
        summary.append(result)
    return summary


def inspect(node, path):
    linked, _ = pending.inspect(node, approval.capture(node), path)
    tree_call, = [r for r in linked["parent"]["relocations"] if r["offset"] == 0x359]
    require(tree_call["target_va"] == hex(START) and tree_call["symbol_size"] == SIZE, "tree call")
    probe = Image(path)
    syms = probe.elf.get_section_by_name(".symtab")
    fn, = [s for s in syms.iter_symbols() if s["st_size"] == SIZE and s["st_value"] == int(tree_call["probe_va"], 16)
           and "BTreeMap" in s.name and "6insert17" in s.name]
    a = fn["st_value"]
    require(tree_call["symbol"] == fn.name, "tree symbol")
    t, p = frame(node, START, SIZE), frame(probe, a, SIZE)
    require(t["lsda"] is None and p["lsda"] is None and t["cie_hex"] == p["cie_hex"], "CIE or LSDA")
    require(t["fde_hex"][:8]+t["fde_hex"][24:] == p["fde_hex"][:8]+p["fde_hex"][24:], "FDE")
    target, body = node.read(START, SIZE), probe.read(a, SIZE)
    slot, child = dest(body, a, 0x46), dest(body, a, 0x166)
    check_calls(target, START, 0x64dfb50, CHILD)
    check_calls(body, a, slot, child)
    memcmp(node, 0x64dfb50)
    memcmp(probe, slot)
    rows = []
    for r in probe.elf.get_section_by_name(".rela.text").iter_relocations():
        off = r["r_offset"] - a
        if not 0 <= off < SIZE:
            continue
        sym = syms.get_symbol(r["r_info_sym"])
        kind = r["r_info_type"]
        require(r["r_addend"] == -4, "addend")
        if off == 0x46:
            require(kind == 9 and sym.name == "memcmp", "GOTPCREL")
        else:
            require(off == 0x166 and kind == 4 and "VacantEntry" in sym.name and
                    "12insert_entry17" in sym.name and sym["st_value"] == child and
                    sym["st_size"] == 285, "PLT32")
        rows.append(dict(offset=off, width=4, type=kind, addend=-4, symbol=sym.name,
                         target_va=hex(dest(target, START, off)), probe_va=hex(dest(body, a, off))))
    require(sorted(r["offset"] for r in rows) == [0x46, 0x166], "fields")
    result = compare(body, target, rows)
    require(result["relocation_qualified"], "tree mismatch")
    return dict(start=START, end=END, symbol=fn.name, source_offset=0, target_fde=t, source_fde=p,
                source_body_sha256=digest(body), target_body_sha256=digest(target), comparison=result,
                target_child=frame(node, CHILD, 285), source_child=frame(probe, child, 285),
                linked_pending=linked, helpers=helpers(node, probe, linked, child),
                text_sha256=digest(probe.elf.get_section_by_name(".text").data()), relocations=rows), body


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    require(rec["start"] == START and rec["comparison"]["relocation_qualified"], "tree")
    path = HERE.relative_to(ROOT).as_posix()
    binary, evidence = path + "/bodies.bin", path + "/census.json"
    window = dict(
        id=WINDOW_PREFIX + "3900d60", component="l1-shared", dependency="rust-alloc", target="node115",
        label="alloc BTreeMap insertion of pending agent address and deadline (0x3900d60)",
        start=START, end=END, target_body_sha256=rec["target_body_sha256"],
        source=dict(path=binary, encoding="binary", offset=0, length=SIZE, body_sha256=bodies_sha),
        source_kind="Rust 1.95.0 alloc BTreeSet<(Address, NaiveDateTime)> insertion",
        boundary_basis="Complete target and probe FDEs and linked symbol, checked memcmp and vacant insertion",
        evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, evidence: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == SHA, "target")
    for site in CALLERS:
        call = node.read(site, 5)
        require(call[0] == 0xe8 and dest(call, site, 1) == START, "incoming edge")
    old = json.loads((BASE / "census.json").read_text())["records"][0]
    prior, = [r for r in old["relocations"] if r["target_va"] == hex(START)]
    require(prior["symbol_size"] == 2658, "prior extent")
    one, two = [inspect(node, args.directory/d/"release/agent_approve_probe") for d in ("first", "second")]
    require(one == two, "two builds disagree")
    rec, body = one
    target = node.read(START, SIZE)
    for i in range(SIZE):
        bad = bytearray(target)
        bad[i] ^= 1
        if compare(body, bad, rec["relocations"])["relocation_qualified"]:
            try:
                check_calls(bad, START, 0x64dfb50, CHILD)
            except ValueError:
                continue
            raise ValueError("missed endpoint mutation")
    for bad in (body[:-1], body+b"\0"):
        try:
            compare(bad, target, rec["relocations"])
        except ValueError:
            continue
        raise ValueError("bad extent")
    rec["controls"] = dict(byte_flips=SIZE, extent_changes=2, prior_size=prior["symbol_size"])
    doc = dict(target_sha256=SHA, incoming=CALLERS, records=[rec])
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name+" drift")
    print(SHA, "two builds agree", rec["text_sha256"])
    print(hex(START), rec["comparison"], rec["controls"])
    for row in rec["helpers"]:
        print(row["target"], row["target_size"], row["probe_size"],
              row.get("comparison", {}).get("equal_non_relocation_bytes", "different sizes"))
    linked = rec["linked_pending"]
    for name, entry in [("0x3be8990", linked["parent"]), ("0x3eca790", linked)]:
        m = entry["comparison"]
        print(name, m["raw_equal_bytes"], "/", m["bytes"], "raw,",
              m["equal_non_relocation_bytes"], "/", m["non_relocation_bytes"], "outside fields")


if __name__ == "__main__":
    main()
