#!/usr/bin/env python3
"""RE-002 (#3929): Wave-3 h2/hyper/hyper-tls/native-tls/futures-util pure-vendor FDE census on Node #115.

Matches complete `.eh_frame` `.text` FDEs compiled offline from unmodified
permissively licensed crates.io sources (`h2 0.3.26` / `0.3.27`, `hyper 0.14.16` /
`0.14.29` / `0.14.32`, `hyper-tls 0.5.0`, `native-tls 0.2.18`, `tokio-native-tls 0.3.1`,
`axum 0.6.20`, `http 0.2.12`, `http-body 0.4.6`, `futures-util`, `openssl 0.10.82`,
`tokio 1.53.1` [default-features=false], `hashbrown`, `memchr`, `tracing 0.1.41[log]`,
`log 0.4.35[max_level_off]`) under `rustc +1.95.0` ThinLTO (`opt-level=3`,
`overflow-checks=true`, `tikv-jemallocator=0.6.0`, `RUSTFLAGS="-C save-temps"`) across
four deterministic lanes:
  - `lane_h1416_def`: `harness/w_h1416` (`hyper 0.14.16` + `h2 0.3.26`, default CGUs)
  - `lane_h1416_cgu1`: `harness/w_h1416` (`hyper 0.14.16` + `h2 0.3.26`, `-C codegen-units=1`)
  - `lane_h1429_ext`: `harness/w_h1429` (`hyper 0.14.29` + `h2 0.3.26` + `axum 0.6.20`, default CGUs)
  - `lane_h1432_h227`: `harness/w_h1432` (`hyper 0.14.32` + `h2 0.3.27`, default CGUs)

Strictly dependency-tagged ONLY (`dependency: "vendored-crates"`,
`component: "foundation"`, zero first-party credit, zero `drop_in_place`,
zero `core`/`alloc`/`std` sysroot credit).
"""
import argparse
import bisect
from collections import Counter
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / "artifacts/node/115/hl-node").is_file() and (p / "tools/byte_progress.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
TARGET = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = "research/work-items/RE-002-i3929-h2-hyper-vendor-wave2"
WINDOW_PREFIX = "node115-i3929-hhw2-"
MIN_BYTES = 48
MIN_UNMASKED_BYTES = 36

CRATE_META = {
    "h2": ("vendored-crates:h2", "h2", "0.3.26", "MIT"),
    "hyper": ("vendored-crates:hyper", "hyper", "0.14.16", "MIT"),
    "hyper_tls": ("vendored-crates:hyper-tls", "hyper-tls", "0.5.0", "MIT OR Apache-2.0"),
    "http": ("vendored-crates:http", "http", "0.2.12", "MIT OR Apache-2.0"),
    "http_body": ("vendored-crates:http-body", "http-body", "0.4.6", "MIT"),
    "httparse": ("vendored-crates:httparse", "httparse", "1.10.1", "MIT OR Apache-2.0"),
    "httpdate": ("vendored-crates:httpdate", "httpdate", "1.0.4", "MIT OR Apache-2.0"),
    "axum": ("vendored-crates:axum", "axum", "0.6.20", "MIT"),
    "axum_core": ("vendored-crates:axum-core", "axum-core", "0.3.4", "MIT"),
    "matchit": ("vendored-crates:matchit", "matchit", "0.7.3", "MIT AND BSD-3-Clause"),
    "tower": ("vendored-crates:tower", "tower", "0.4.13", "MIT"),
    "tower_service": ("vendored-crates:tower-service", "tower-service", "0.3.3", "MIT"),
    "tower_layer": ("vendored-crates:tower-layer", "tower-layer", "0.3.3", "MIT"),
    "futures_util": ("vendored-crates:futures-util", "futures-util", "0.3.34", "MIT OR Apache-2.0"),
    "futures_core": ("vendored-crates:futures-core", "futures-core", "0.3.34", "MIT OR Apache-2.0"),
    "futures_channel": ("vendored-crates:futures-channel", "futures-channel", "0.3.34", "MIT OR Apache-2.0"),
    "futures_sink": ("vendored-crates:futures-sink", "futures-sink", "0.3.34", "MIT OR Apache-2.0"),
    "futures_task": ("vendored-crates:futures-task", "futures-task", "0.3.34", "MIT OR Apache-2.0"),
    "tokio": ("vendored-crates:tokio", "tokio", "1.53.1", "MIT"),
    "tokio_util": ("vendored-crates:tokio-util", "tokio-util", "0.7.20", "MIT"),
    "tokio_native_tls": ("vendored-crates:tokio-native-tls", "tokio-native-tls", "0.3.1", "MIT"),
    "native_tls": ("vendored-crates:native-tls", "native-tls", "0.2.18", "MIT OR Apache-2.0"),
    "openssl": ("vendored-crates:openssl", "openssl", "0.10.82", "Apache-2.0"),
    "bytes": ("vendored-crates:bytes", "bytes", "1.11.1", "MIT"),
    "hashbrown": ("vendored-crates:hashbrown", "hashbrown", "0.17.2", "MIT OR Apache-2.0"),
    "memchr": ("vendored-crates:memchr", "memchr", "2.8.4", "Unlicense OR MIT"),
    "slab": ("vendored-crates:slab", "slab", "0.4.12", "MIT"),
    "mio": ("vendored-crates:mio", "mio", "1.2.6", "MIT"),
    "socket2": ("vendored-crates:socket2", "socket2", "0.5.10", "MIT OR Apache-2.0"),
    "serde": ("vendored-crates:serde", "serde", "1.0.230", "MIT OR Apache-2.0"),
    "serde_core": ("vendored-crates:serde_core", "serde_core", "1.0.230", "MIT OR Apache-2.0"),
    "serde_json": ("vendored-crates:serde_json", "serde_json", "1.0.157", "MIT OR Apache-2.0"),
    "tracing": ("vendored-crates:tracing", "tracing", "0.1.41", "MIT"),
    "tracing_core": ("vendored-crates:tracing-core", "tracing-core", "0.1.34", "MIT"),
    "want": ("vendored-crates:want", "want", "0.3.2", "MIT"),
    "try_lock": ("vendored-crates:try-lock", "try-lock", "0.2.5", "MIT"),
    "indexmap": ("vendored-crates:indexmap", "indexmap", "2.15.0", "Apache-2.0 OR MIT"),
    "itoa": ("vendored-crates:itoa", "itoa", "1.0.19", "MIT OR Apache-2.0"),
    "ryu": ("vendored-crates:ryu", "ryu", "1.0.23", "Apache-2.0 OR BSL-1.0"),
    "percent_encoding": ("vendored-crates:percent-encoding", "percent-encoding", "2.3.2", "MIT OR Apache-2.0"),
    "form_urlencoded": ("vendored-crates:form_urlencoded", "form_urlencoded", "1.2.3", "MIT OR Apache-2.0"),
    "mime": ("vendored-crates:mime", "mime", "0.3.18", "MIT OR Apache-2.0"),
}

LANE_VERSION_OVERRIDES = {
    ("lane_h1429_ext", "hyper"): "0.14.29",
    ("lane_h1429_ext", "futures-util"): "0.3.31",
    ("lane_h1432_h227", "hyper"): "0.14.32",
    ("lane_h1432_h227", "h2"): "0.3.27",
}

FIRST_PARTY_PREFIXES = (
    "base/", "l1/", "node/", "db/", "net_utils/", "info_server/",
    "evm_rpc/", "global_constants/", "bincode_fork/",
)

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, compare, load_registry, relaxation_bytes  # noqa: E402
from census_evidence import is_target_disassembly, own_placements  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def require(cond: bool, msg: str):
    if not cond:
        raise AssertionError(msg)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_symbol(sym: str):
    if "drop_in_place" in sym:
        return None
    if not sym.startswith("_ZN"):
        return None
    m_lt = re.match(r"^_ZN\d+_\$LT\$(?:\$RF\$(?:mut\$u20\$)?)?([^$]+)", sym)
    if m_lt:
        owner = m_lt.group(1)
        crate_id = owner.split("..", 1)[0]
    else:
        m = re.match(r"^_ZN(\d+)", sym)
        if not m:
            return None
        n = int(m.group(1))
        crate_id = sym[3 + len(m.group(1)):3 + len(m.group(1)) + n]
    if crate_id.startswith("hl_i3929_hhw2_") or crate_id in ("core", "alloc", "std", "T"):
        return None
    if sym.startswith(("_ZN4core", "_ZN5alloc", "_ZN3std")):
        return None
    return CRATE_META.get(crate_id)


def is_first_party_location(loc: str) -> bool:
    if "/home/ubuntu/hl/" in loc and "z_vendor/" not in loc and "z_forks/" not in loc:
        return True
    return loc.startswith(FIRST_PARTY_PREFIXES)


def object_functions_xindex(obj: bytes):
    if obj[:4] != b"\x7fELF":
        return
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    if e_shnum == 0:
        e_shnum = struct.unpack_from("<Q", obj, e_shoff + 32)[0]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = struct.unpack_from("<I", obj, e_shoff + 44)[0]
    shs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off, shstr_sz = shs[e_shstrndx][4], shs[e_shstrndx][5]
    shstr = obj[shstr_off:shstr_off + shstr_sz]
    symtab_i = next((i for i, s in enumerate(shs) if s[1] == 2), None)
    if symtab_i is None:
        return
    symtab = shs[symtab_i]
    strtab = shs[symtab[6]]
    strbytes = obj[strtab[4]:strtab[4] + strtab[5]]
    xindex_sh = next((s for s in shs if s[1] == 18 and s[6] == symtab_i), None)
    xindex = obj[xindex_sh[4]:xindex_sh[4] + xindex_sh[5]] if xindex_sh else None
    rela_by_sec = {s[7]: s for s in shs if s[1] == 4}

    syms_by_sec = {}
    for sym_i, pos in enumerate(range(symtab[4], symtab[4] + symtab[5], symtab[9])):
        st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", obj, pos)
        if st_shndx == 0xFFFF and xindex is not None:
            st_shndx = struct.unpack_from("<I", xindex, sym_i * 4)[0]
        if (st_info & 0xF) == 2 and st_size > 0 and st_val == 0 and 0 < st_shndx < len(shs):
            end = strbytes.find(b"\x00", st_name)
            name = strbytes[st_name:end].decode("utf-8", "replace")
            syms_by_sec.setdefault(st_shndx, []).append(name)

    for sec_i, names in syms_by_sec.items():
        sh = shs[sec_i]
        if not (sh[2] & 0x4):
            continue
        sec_name_end = shstr.find(b"\x00", sh[0])
        sec_name = shstr[sh[0]:sec_name_end].decode("utf-8", "replace")
        if not sec_name.startswith(".text"):
            continue
        body = obj[sh[4]:sh[4] + sh[5]]
        rels = []
        rsh = rela_by_sec.get(sec_i)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, pos)
                rels.append((r_off, r_info & 0xFFFFFFFF, r_add))
        yield names, body, rels


def load_node115_elf(data: bytes):
    secs = {s["name"]: s for s in sections(data)}
    text, ro, dr, rd = secs[".text"], secs[".rodata"], secs[".data.rel.ro"], secs[".rela.dyn"]
    ro_va, ro_off, ro_end = ro["address"], ro["offset"], ro["address"] + ro["size"]
    dr_va, dr_off, dr_end = dr["address"], dr["offset"], dr["address"] + dr["size"]
    rel_map = {}
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_off] = r_add
    loc_by_va = {}
    for off_va, ptr in rel_map.items():
        if dr_va <= off_va <= dr_end - 24 and ro_va <= ptr < ro_end:
            flen, line, col = struct.unpack_from("<QII", data, dr_off + (off_va - dr_va) + 8)
            if 6 <= flen <= 260 and 1 <= line <= 500000 and 1 <= col <= 5000 and ptr + flen <= ro_end:
                raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + flen]
                if raw.endswith(b".rs") and all(32 <= b < 127 for b in raw):
                    loc_by_va[off_va] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f["start"]: f["end"] for f in fdes if f["section"] == ".text"}
    return text, loc_by_va, fdes, fde_by_start


def check_location_proof(data: bytes, text: dict, loc_by_va: dict, start: int, relocations: list):
    t_va, t_off = text["address"], text["offset"]
    locs = []
    for r in relocations:
        if r.get("kind", r.get("type")) == 2:
            off = r["offset"]
            disp = struct.unpack_from("<i", data, t_off + (start - t_va) + off)[0]
            tva = start + off + disp - r["addend"]
            loc = loc_by_va.get(tva)
            if loc is not None:
                if is_first_party_location(loc):
                    return None
                locs.append(loc)
    return sorted(set(locs))


def load_occupied_intervals(include_work_items: bool = True):
    intervals = []
    bw = load_registry(ROOT)
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    for w in bw["windows"]:
        if w.get("target") != "node115" or w.get("id", "").startswith(WINDOW_PREFIX):
            continue
        intervals.append((w["start"], w["end"]))
    if include_work_items:
        wi_root = ROOT / "research/work-items"
        for p in sorted(wi_root.glob("*/*.json")):
            if p.parent.name == HERE.name or p.name == "licenses.json":
                continue
            try:
                d = json.loads(p.read_text())
            except Exception:
                continue
            rows = None
            if isinstance(d, dict):
                for key in ("windows", "entries", "records", "matches"):
                    if isinstance(d.get(key), list) and d[key] and isinstance(d[key][0], dict):
                        rows = d[key]
                        break
            elif isinstance(d, list) and d and isinstance(d[0], dict):
                rows = d
            if not rows:
                continue
            for w in rows:
                if is_target_disassembly(w):
                    continue
                s = w.get("start", w.get("start_va"))
                e = w.get("end", w.get("end_va"))
                if s is None or e is None:
                    continue
                if isinstance(s, str):
                    s = int(s, 16) if s.startswith("0x") else int(s)
                if isinstance(e, str):
                    e = int(e, 16) if e.startswith("0x") else int(e)
                if isinstance(s, int) and isinstance(e, int) and e > s:
                    digest_val = w.get("source_body_sha256", w.get("sha256", w.get("target_body_sha256")))
                    if (p, w.get("id"), s, e, digest_val) in placements:
                        continue
                    intervals.append((s, e))
    intervals.sort()
    merged = []
    for s, e in intervals:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps_any(merged, s: int, e: int) -> bool:
    idx = bisect.bisect_right(merged, (s, float("inf")))
    if idx > 0 and merged[idx - 1][1] > s:
        return True
    if idx < len(merged) and merged[idx][0] < e:
        return True
    return False


def parse_templates_from_deps(deps_dirs):
    objs = []
    for lane_name, d in deps_dirs:
        found = sorted(d.glob("*.rcgu.o"))
        if not found:
            raise SystemExit(f"No *.rcgu.o files found in {d}")
        for o in found:
            objs.append((lane_name, o))
    templates = {}
    for lane_name, obj_p in objs:
        obj = obj_p.read_bytes()
        for names, body, rels in object_functions_xindex(obj):
            sym = next((n for n in names if classify_symbol(n) is not None), None)
            if not sym or len(body) < MIN_BYTES:
                continue
            rel_dicts = []
            masked = set()
            valid = True
            for r_off, r_typ, r_add in rels:
                if r_typ in (2, 4, 9, 19, 22, 23, 41, 42):
                    w = 4
                else:
                    valid = False
                    break
                rel_dicts.append({"offset": r_off, "width": w, "kind": r_typ, "addend": r_add})
                lo = max(0, r_off - 4) if r_typ in (19, 22, 41, 42) else r_off
                hi = min(len(body), r_off + 12) if r_typ == 19 else min(len(body), r_off + w)
                masked.update(range(lo, hi))
            if not valid:
                continue
            if len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
                continue
            rel_dicts.sort(key=lambda r: (r["offset"], r["kind"], r["addend"]))
            mb = bytearray(body)
            for k in masked:
                mb[k] = 0
            rel_key = tuple((r["offset"], r["width"], r["kind"], r["addend"]) for r in rel_dicts)
            key = (len(body), bytes(mb), rel_key)
            if key not in templates:
                dep, crate, ver, lic = classify_symbol(sym)
                ver = LANE_VERSION_OVERRIDES.get((lane_name, crate), ver)
                templates[key] = {
                    "symbol": re.sub(r"\.llvm\.\d+$", "", sym),
                    "lane": lane_name,
                    "dependency": dep,
                    "crate": crate,
                    "crate_version": ver,
                    "license": lic,
                    "body": body,
                    "relocations": rel_dicts,
                    "masked": masked,
                }
    return templates


def resolve_relocations(body: bytes, tgt: bytes, rels: list):
    out = []
    for r in rels:
        rc = dict(r)
        k = r["kind"]
        if k in (19, 22):
            found = None
            for rn in TLS_RELAXATIONS:
                if relaxation_bytes(body, tgt, r["offset"], k, rn) is not None:
                    found = rn
                    break
            if not found:
                return None
            rc["relaxation"] = found
        elif k in (41, 42):
            for rn in RELAXATIONS:
                if relaxation_bytes(body, tgt, r["offset"], k, rn) is not None:
                    rc["relaxation"] = rn
                    break
        out.append(rc)
    return out


LANE_SPECS = [
    ("lane_h1416_def", "w_h1416", "-C save-temps"),
    ("lane_h1416_cgu1", "w_h1416", "-C save-temps -C codegen-units=1"),
    ("lane_h1429_ext", "w_h1429", "-C save-temps"),
    ("lane_h1432_h227", "w_h1432", "-C save-temps"),
]


def build_all_lanes(target_root: Path):
    out = []
    for lane_name, sub_dir, extra_flags in LANE_SPECS:
        lane_dir = target_root / lane_name
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(lane_dir)
        env["RUSTFLAGS"] = extra_flags
        subprocess.check_call(
            [
                "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                "--target", "x86_64-unknown-linux-gnu",
                "--manifest-path", str(HERE / "harness" / sub_dir / "Cargo.toml"),
            ],
            env=env,
        )
        out.append((lane_name, lane_dir / "x86_64-unknown-linux-gnu/release/deps"))
    return out


def generate(build_root: Path):
    data = (ROOT / TARGET).read_bytes()
    require(sha(data) == TARGET_SHA256, "Target binary SHA-256 mismatch")
    text, loc_by_va, fdes, _ = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_occupied_intervals(include_work_items=True)
    deps_dirs = [
        (lane_name, build_root / lane_name / "x86_64-unknown-linux-gnu/release/deps")
        for lane_name, _, _ in LANE_SPECS
    ]
    templates = parse_templates_from_deps(deps_dirs)

    fdes_by_len = {}
    for f in fdes:
        if f["section"] != ".text":
            continue
        s, e = f["start"], f["end"]
        if e - s < MIN_BYTES or overlaps_any(occupied, s, e):
            continue
        fdes_by_len.setdefault(e - s, []).append((s, e))

    matched = {}
    rejected_loc = 0
    for tpl in templates.values():
        body = tpl["body"]
        sz = len(body)
        cands = fdes_by_len.get(sz)
        if not cands:
            continue
        unmasked_idx = [i for i in range(sz) if i not in tpl["masked"]]
        step = max(1, len(unmasked_idx) // 16)
        probe = [(unmasked_idx[k], body[unmasked_idx[k]]) for k in range(0, len(unmasked_idx), step)]
        for s, e in cands:
            if s in matched:
                continue
            off = t_off + (s - t_va)
            tgt = data[off:off + sz]
            if any(tgt[i] != b for i, b in probe):
                continue
            adj_rels = resolve_relocations(body, tgt, tpl["relocations"])
            if adj_rels is None:
                continue
            try:
                res = compare(body, tgt, adj_rels)
            except Exception:
                continue
            if not res["relocation_qualified"]:
                continue
            locs = check_location_proof(data, text, loc_by_va, s, adj_rels)
            if locs is None:
                rejected_loc += 1
                continue
            matched[s] = (s, e, tpl, adj_rels, res, locs, sha(tgt))

    rows = sorted(matched.values(), key=lambda x: x[0])
    for i in range(1, len(rows)):
        require(rows[i][0] >= rows[i - 1][1], f"Internal overlap at {rows[i][0]:#x}")

    bodies_buf = bytearray()
    body_index = {}
    records = []
    by_crate_w = Counter()
    by_crate_b = Counter()
    by_lane_w = Counter()
    by_lane_b = Counter()
    tls_windows = 0
    tpoff32_windows = 0
    loc_proven_w = 0
    raw_equal_w = 0
    for s, e, tpl, adj_rels, res, locs, tsha in rows:
        body = tpl["body"]
        bsha = sha(body)
        if bsha not in body_index:
            boff = len(bodies_buf)
            bodies_buf.extend(body)
            body_index[bsha] = (boff, len(body))
        boff, blen = body_index[bsha]
        nbytes = e - s
        by_crate_w[tpl["crate"]] += 1
        by_crate_b[tpl["crate"]] += nbytes
        by_lane_w[tpl["lane"]] += 1
        by_lane_b[tpl["lane"]] += nbytes
        if locs:
            loc_proven_w += 1
        if any("relaxation" in r for r in adj_rels):
            tls_windows += 1
        if any(r.get("kind") == 23 for r in adj_rels):
            tpoff32_windows += 1
        if res["raw_equal"]:
            raw_equal_w += 1
        records.append({
            "id": f"{WINDOW_PREFIX}{s:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": "vendored-crates",
            "dependency_identity": tpl["dependency"],
            "crate": tpl["crate"],
            "crate_version": tpl["crate_version"],
            "license": tpl["license"],
            "lane": tpl["lane"],
            "source_kind": "published-crate rebuild",
            "start": s,
            "end": e,
            "bytes": nbytes,
            "raw_equal": res["raw_equal"],
            "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_qualified": True,
            "target_body_sha256": tsha,
            "source_symbol": tpl["symbol"],
            "source_body_sha256": bsha,
            "source_offset": boff,
            "source_body_len": blen,
            "relocations": adj_rels,
            "locations": locs,
        })

    bodies_bytes = bytes(bodies_buf)
    (HERE / "bodies.bin").write_bytes(bodies_bytes)
    total_bytes = sum(r["bytes"] for r in records)
    raw_bytes = sum(r["raw_equal_bytes"] for r in records)
    doc = {
        "schema_version": 1,
        "target": TARGET,
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
        "profile": 'opt-level=3, overflow-checks=true, lto="thin", tikv-jemallocator=0.6.0, tracing=0.1.41[log], log=0.4.35[max_level_off] (lane_h1416_def + lane_h1416_cgu1 + lane_h1429_ext + lane_h1432_h227)',
        "component": "foundation",
        "dependency": "vendored-crates",
        "window_prefix": WINDOW_PREFIX,
        "window_count": len(records),
        "raw_equal_windows": raw_equal_w,
        "tls_relaxed_windows": tls_windows,
        "tpoff32_windows": tpoff32_windows,
        "location_proven_windows": loc_proven_w,
        "rejected_first_party_location": rejected_loc,
        "total_bytes": total_bytes,
        "raw_equal_bytes": raw_bytes,
        "unique_bodies": len(body_index),
        "bodies_sha256": sha(bodies_bytes),
        "by_crate": {
            c: {"windows": by_crate_w[c], "bytes": by_crate_b[c]}
            for c in sorted(by_crate_w)
        },
        "by_lane": {
            ln: {"windows": by_lane_w[ln], "bytes": by_lane_b[ln]}
            for ln in sorted(by_lane_w)
        },
        "records": records,
    }
    census_bytes = (json.dumps(doc, indent=2) + "\n").encode()
    (HERE / "census.json").write_bytes(census_bytes)
    print(
        f"Generated {len(records)} pure-vendor FDEs ({total_bytes:,} B, "
        f"{raw_bytes:,} raw-equal, {raw_equal_w} raw-equal FDEs, "
        f"{tls_windows} TLS-relaxed, {tpoff32_windows} TPOFF32, "
        f"{loc_proven_w} Location-proven, rejected_1p={rejected_loc})"
    )
    for c, info in doc["by_crate"].items():
        print(f"  crate {c:18s}: {info['windows']:4d} FDEs, {info['bytes']:8,d} B")
    for ln, info in doc["by_lane"].items():
        print(f"  lane  {ln:18s}: {info['windows']:4d} FDEs, {info['bytes']:8,d} B")


def verify(rebuild: bool = False):
    data = (ROOT / TARGET).read_bytes()
    require(sha(data) == TARGET_SHA256, "Target binary SHA-256 mismatch")
    doc = json.loads((HERE / "census.json").read_text())
    bodies = (HERE / "bodies.bin").read_bytes()
    require(doc["target_sha256"] == TARGET_SHA256, "census.json target_sha256 mismatch")
    require(sha(bodies) == doc["bodies_sha256"], "bodies.bin SHA-256 mismatch")
    text, loc_by_va, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_occupied_intervals(include_work_items=False)
    registered = {}
    for w in load_registry(ROOT)["windows"]:
        if w.get("target") == "node115":
            registered.setdefault(w["id"], (w["start"], w["end"]))
    held = {}
    for wid, ext in registered.items():
        held.setdefault(ext, set()).add(wid)

    rebuilt_shas = None
    if rebuild:
        tdir = ROOT / "work/i3929/h2-hyper-vendor-wave2-verify"
        deps_dirs = build_all_lanes(tdir)
        rebuilt_templates = parse_templates_from_deps(deps_dirs)
        rebuilt_shas = {sha(t["body"]) for t in rebuilt_templates.values()}

    recs = doc["records"]
    require(len(recs) == doc["window_count"] and len(recs) > 0, "window_count mismatch")
    seen_ids = set()
    prev_end = -1
    total_b = raw_b = 0
    superseded = 0
    for r in recs:
        s, e = r["start"], r["end"]
        require(r["id"].startswith(WINDOW_PREFIX) and r["id"] not in seen_ids, f"bad id {r['id']}")
        seen_ids.add(r["id"])
        require(s >= prev_end, f"internal overlap at {hex(s)}")
        prev_end = e
        require(fde_by_start.get(s) == e, f"not exact FDE at {hex(s)}")
        if r["id"] in registered:
            require(registered[r["id"]] == (s, e), f"registered extent differs for {r['id']}")
            require(not overlaps_any(occupied, s, e), f"occupied overlap at {hex(s)}")
        elif held.get((s, e)):
            superseded += 1
        else:
            require(not overlaps_any(occupied, s, e), f"occupied overlap at {hex(s)}")
        require(r["dependency"] == "vendored-crates" and r["component"] == "foundation", f"bad tag {r['id']}")
        require(classify_symbol(r["source_symbol"]) is not None, f"unclassified symbol {r['source_symbol']}")
        body = bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
        require(len(body) == e - s == r["bytes"], f"body len mismatch for {r['id']}")
        require(sha(body) == r["source_body_sha256"], f"body sha mismatch for {r['id']}")
        if rebuilt_shas is not None:
            require(r["source_body_sha256"] in rebuilt_shas, f"rebuilt body missing for {r['id']}")
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        require(sha(tgt) == r["target_body_sha256"], f"target sha mismatch for {r['id']}")
        res = compare(body, tgt, r["relocations"])
        require(res["relocation_qualified"], f"not reloc-qualified for {r['id']}")
        require(res["raw_equal_bytes"] == r["raw_equal_bytes"], f"raw_equal_bytes mismatch for {r['id']}")
        locs = check_location_proof(data, text, loc_by_va, s, r["relocations"])
        require(locs is not None and locs == r["locations"], f"location proof mismatch for {r['id']}")
        total_b += r["bytes"]
        raw_b += res["raw_equal_bytes"]
    require(total_b == doc["total_bytes"] and raw_b == doc["raw_equal_bytes"], "totals mismatch")
    print(
        f"VERIFIED: {len(recs)} FDEs, {total_b:,} B ({raw_b:,} raw-equal), "
        f"0 overlaps, 0 first-party leaks; {superseded} superseded by same-extent windows."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    if args.generate:
        if not (args.generate / "lane_h1416_def/x86_64-unknown-linux-gnu/release/deps").is_dir():
            build_all_lanes(args.generate)
        generate(args.generate)
    else:
        verify(rebuild=args.rebuild)


if __name__ == "__main__":
    main()
