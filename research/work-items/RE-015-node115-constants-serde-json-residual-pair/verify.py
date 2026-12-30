"""RE-015 / #3909: reproduce the last two node #115 global_constants CGU FDEs
(serde_json Deserializer::peek_error / ::error) and the out-of-line
SliceRead::position_of_index they call, from unmodified crates.io
serde_json 1.0.149 + memchr 2.7.6 under the existing rustc 1.95.0 ThinLTO
profile, and re-check all 40 CGU FDEs in that same single build.

Static comparison only: the captured node binary is read, never executed.
Mask: 4-byte displacement fields of RIP-relative memory operands and of
rel32 call/jmp/jcc whose destination leaves the function. Every masked field
is recorded as (our destination, node destination) and the union of all pairs
must be a one-to-one map that also agrees with the window matches themselves.
"""
from __future__ import annotations

import argparse, hashlib, json, os, shutil, struct, subprocess, sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CGU = (0x1772F80, 0x1778AD7)
EXTRA = [0x5C56920]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents  # noqa: E402

CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Img:
    def __init__(self, path: Path):
        self.data = path.read_bytes()
        self.sha = hashlib.sha256(self.data).hexdigest()
        rows = fde_extents.fde_extents(self.data)[1]
        self.fdes = {r["start"]: r["end"] for r in rows if r["section"] == ".text"}
        e = self.data
        phoff = struct.unpack_from("<Q", e, 0x20)[0]
        phentsize, phnum = struct.unpack_from("<HH", e, 0x36)
        self.loads = []
        for i in range(phnum):
            p_type, _, off, va, _, filesz = struct.unpack_from("<IIQQQQ", e, phoff + i * phentsize)
            if p_type == 1:
                self.loads.append((va, off, filesz))

    def relative(self) -> dict[int, int]:
        """R_X86_64_RELATIVE targets of .rela.dyn (file-backed pointer initialisers)."""
        if hasattr(self, "_rel"):
            return self._rel
        e = self.data
        shoff = struct.unpack_from("<Q", e, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", e, 0x3A)
        hdr = [struct.unpack_from("<IIQQQQIIQQ", e, shoff + i * shentsize) for i in range(shnum)]
        strtab = hdr[shstrndx][4]
        self._rel = {}
        for h in hdr:
            name = e[strtab + h[0]: e.index(b"\0", strtab + h[0])]
            if name == b".rela.dyn":
                for off in range(h[4], h[4] + h[5], 24):
                    r_off, info, add = struct.unpack_from("<QQq", e, off)
                    if info & 0xFFFFFFFF == 8:
                        self._rel[r_off] = add
        return self._rel

    def location(self, va: int):
        """Decode a core::panic::Location {file: &str, line: u32, col: u32} at va, or None."""
        ptr = self.relative().get(va)
        if ptr is None:
            return None
        try:
            n, line, col = struct.unpack("<QII", self.read(va + 8, 16))
            path = self.read(ptr, n).decode()
        except (ValueError, UnicodeDecodeError, struct.error):
            return None
        return (path, line, col) if path.endswith(".rs") and 0 < n < 512 else None

    def read(self, va: int, n: int) -> bytes:
        for v, off, sz in self.loads:
            if v <= va and va + n <= v + sz:
                return self.data[off + va - v: off + va - v + n]
        raise ValueError(hex(va))


def fields(code: bytes, va: int):
    """Yield (offset, destination) for every displacement field that may carry a relocation."""
    end = va + len(code)
    for ins in CS.disasm(code, va):
        off = ins.address - va
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                yield off + ins.disp_offset, ins.address + ins.size + op.mem.disp
        if ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_JUMP):
            op = ins.operands[0]
            if op.type == capstone.x86.X86_OP_IMM and ins.imm_size == 4 and not (va <= op.imm < end):
                yield off + ins.imm_offset, op.imm


def compare(node_code: bytes, node_va: int, ours: bytes, our_va: int):
    if len(node_code) != len(ours):
        return None
    pairs, mask = [], set()
    for k, dest in fields(ours, our_va):
        mask.update(range(k, k + 4))
        nd_ = int.from_bytes(node_code[k:k + 4], "little", signed=True)
        od_ = int.from_bytes(ours[k:k + 4], "little", signed=True)
        pairs.append((k, dest, node_va + (dest - our_va) + nd_ - od_))
    if any(ours[k] != node_code[k] and k not in mask for k in range(len(ours))):
        return None
    raw = sum(1 for a, b in zip(ours, node_code) if a == b)
    return {"raw_equal": raw, "masked": len(mask), "pairs": pairs}


def symtab(path: Path) -> dict[int, str]:
    out = subprocess.run(["nm", "--defined-only", str(path)], capture_output=True, text=True, check=True).stdout
    m: dict[int, str] = {}
    for line in out.splitlines():
        a, _, n = line.split(" ", 2)
        m.setdefault(int(a, 16), n)
    return m


def analyse(app: Path) -> tuple[dict, bytes]:
    node, ours = Img(NODE), Img(app)
    if node.sha != NODE_SHA:
        raise SystemExit("node #115 digest mismatch")
    names = symtab(app)
    targets = sorted(s for s in node.fdes if CGU[0] <= s < CGU[1]) + EXTRA
    by_size: dict[int, list[int]] = {}
    for s, e in ours.fdes.items():
        by_size.setdefault(e - s, []).append(s)
    windows = []
    for t in targets:
        n = node.fdes[t] - t
        code = node.read(t, n)
        hits = []
        for s in sorted(by_size.get(n, [])):
            r = compare(code, t, ours.read(s, n), s)
            if r is not None:
                hits.append((s, r))
        windows.append({"node_start": t, "size": n, "hits": hits})
    dmap: dict[int, int] = {}
    rmap: dict[int, int] = {}

    def bind(a: int, b: int) -> bool:
        if dmap.get(a, b) != b or rmap.get(b, a) != a:
            return False
        dmap[a], rmap[b] = b, a
        return True

    def choose(w):
        hits = w["hits"]
        if len(hits) <= 1:
            return hits, 0
        hits = [h for h in hits if dmap.get(h[0], w["node_start"]) == w["node_start"]
                and rmap.get(w["node_start"], h[0]) == h[0]
                and all(dmap.get(d, nd) == nd and rmap.get(nd, d) == d for _, d, nd in h[1]["pairs"])]

        def key(h):
            b = bytearray(ours.read(h[0], w["size"]))
            for k, _, _ in h[1]["pairs"]:
                b[k:k + 4] = bytes(4)
            return bytes(b), tuple(nd for _, _, nd in h[1]["pairs"])
        keys = {key(h) for h in hits}
        return (hits[:1], len(hits)) if len(keys) == 1 else (hits, 0)

    done: dict[int, dict] = {}
    blobs: dict[int, bytes] = {}
    ok_all = True
    for rnd in (0, 1):
        for w in windows:
            if w["node_start"] in done or (rnd == 0 and len(w["hits"]) != 1):
                continue
            hits, equivalent = choose(w)
            rec = {"node_va": hex(w["node_start"]), "size": w["size"], "candidates": len(w["hits"])}
            if len(hits) != 1:
                rec["status"] = "unmatched" if not hits else "ambiguous"
                ok_all = False
                done[w["node_start"]] = rec
                continue
            s, r = hits[0]
            consistent = bind(s, w["node_start"])
            consistent = all([bind(d, nd) for _, d, nd in r["pairs"]]) and consistent
            body = ours.read(s, w["size"])
            rec.update({
                "status": "relocation_qualified" if consistent else "inconsistent_relocation_map",
                "our_va": hex(s), "our_symbol": names.get(s, "?"),
                "byte_identical_equivalent_candidates": equivalent,
                "raw_equal": r["raw_equal"], "masked_bytes": r["masked"], "non_relocation_diffs": 0,
                "our_body_sha256": hashlib.sha256(body).hexdigest(),
                "fields": [[k, hex(nd), names.get(d, "")] for k, d, nd in r["pairs"]],
            })
            ok_all = ok_all and consistent
            blobs[w["node_start"]] = body
            done[w["node_start"]] = rec
    records, blob = [], b""
    for w in windows:
        rec = done[w["node_start"]]
        if w["node_start"] in blobs:
            rec["body_offset"] = len(blob)
            blob += blobs[w["node_start"]]
        records.append(rec)
    locations = []
    for d, nd in sorted(dmap.items()):
        a, b = ours.location(d), node.location(nd)
        if a is None and b is None:
            continue
        same = a is not None and b is not None and a[1:] == b[1:] and Path(a[0]).name == Path(b[0]).name
        locations.append({"node_va": hex(nd), "node": list(b) if b else None, "ours": list(a) if a else None,
                          "line_col_and_file_name_equal": same})
        ok_all = ok_all and same
    cgu = [r for r in records if CGU[0] <= int(r["node_va"], 16) < CGU[1]]
    good = [r for r in cgu if r["status"] == "relocation_qualified"]
    summary = {
        "cgu_fdes": len(cgu), "cgu_bytes": sum(r["size"] for r in cgu),
        "cgu_fdes_relocation_qualified": len(good),
        "cgu_bytes_relocation_qualified": sum(r["size"] for r in good),
        "cgu_raw_equal_bytes": sum(r["raw_equal"] for r in good),
        "extra_windows": [r["node_va"] + ":" + r["status"] for r in records if r not in cgu],
        "destination_pairs": len(dmap), "location_records": len(locations),
        "location_records_node_path_differs": sum(1 for x in locations if x["node"] and x["ours"] and x["node"][0] != x["ours"][0]),
        "one_to_one": ok_all,
    }
    return {"schema_version": 1, "issue": 3909, "target_sha256": NODE_SHA, "app_sha256": ours.sha,
            "summary": summary, "records": records, "locations": locations}, blob


def build(src: Path, out: Path) -> Path:
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(src, out)
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"), RUSTFLAGS="")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "-q"], cwd=out, env=env, check=True)
    return out / "target/release/app"


def check_committed() -> dict:
    """Offline: compare committed compiled bodies with node #115 using committed field offsets."""
    rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
    blob = (HERE / "bodies.bin").read_bytes()
    node = Img(NODE)
    assert node.sha == NODE_SHA
    n_ok = 0
    for r in rec["records"]:
        if r.get("status") != "relocation_qualified":
            continue
        body = blob[r["body_offset"]: r["body_offset"] + r["size"]]
        assert hashlib.sha256(body).hexdigest() == r["our_body_sha256"], r["node_va"]
        va = int(r["node_va"], 16)
        code = node.read(va, r["size"])
        mask = {k + i for k, _, _ in r["fields"] for i in range(4)}
        diffs = [k for k in range(r["size"]) if body[k] != code[k] and k not in mask]
        assert not diffs, (r["node_va"], diffs[:8])
        ends = [(i.address, i.address + i.size) for i in CS.disasm(code, va)]
        for k, nd, _ in r["fields"]:
            end = next(b for a, b in ends if a <= va + k < b)
            disp = int.from_bytes(code[k:k + 4], "little", signed=True)
            assert end + disp == int(nd, 16), (r["node_va"], k)
        n_ok += 1
    return {"relocation_qualified_windows_rechecked": n_ok, **rec["summary"]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true", help="rebuild harness/ with cargo +1.95.0 and re-derive records")
    ap.add_argument("--app", type=Path, help="analyse an already built harness binary instead of rebuilding")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--summary-only", action="store_true", help="print the summary of --app without touching committed files")
    a = ap.parse_args()
    if a.rebuild or a.app:
        app = a.app or build(HERE / "harness", ROOT / "work/re015-serde-json-residual-pair")
        rec, blob = analyse(app)
        js = json.dumps(rec, indent=1) + "\n"
        if a.summary_only:
            pass
        elif a.write:
            (HERE / "records.json").write_text(js)
            (HERE / "bodies.bin").write_bytes(blob)
        else:
            assert (HERE / "records.json").read_text() == js, "records.json differs from rebuild"
            assert (HERE / "bodies.bin").read_bytes() == blob, "bodies.bin differs from rebuild"
        print(json.dumps(rec["summary"], indent=1))
        return
    print(json.dumps(check_committed(), indent=1))


if __name__ == "__main__":
    main()
