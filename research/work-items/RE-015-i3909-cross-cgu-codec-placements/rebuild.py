#!/usr/bin/env python3
"""RE-015 (Issue #3909): Independent relocation placement for all 29 cross-CGU constants codec windows.

Target: Linux x86-64 hl-node #115
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Resolves and places all 153 four-byte relocation fields across the 29 cross-CGU
first-party `constants` windows (ChainName/SpotMarkKind/AwsName serde/rmp/json
visit_str, visit_bytes, Serialize, and enum Chain Visitor::expecting), turning
all 29/29 windows (18,810 B) to 100.00% raw-equal (relocations: null) using
strictly non-circular object-level and ELF-metadata placement rules.
"""

from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

import capstone as cs

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
ROOT = PACKETS.parents[1]

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

EXT_BINDINGS_REL = "research/work-items/RE-002-node115-thinlto-external-slots-link/bindings.json"
EXT_BINDINGS_SHA256 = "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"
STD_CENSUS_REL = "research/work-items/RE-002-node115-thinlto-std-vendor-census/census.json"

CGU_LO = 0x1772F80
CGU_HI = 0x1778D00

CHAIN_NAMES = [b"Local", b"Sandbox", b"Testnet", b"Mainnet"]
SPOT_MARK_NAMES = [b"Spot", b"Mark", b"ExternalPerp"]
AWS_NAMES = [
    b"Ec", b"DummyTokyo", b"DummyTokyo2", b"GaOnchain", b"GbOnchain",
    b"NodeTestnet", b"NodeTestnet2", b"NodeTestnet3", b"NodeTestnet4",
    b"Ea", b"Ea2", b"Ea3", b"EaMm", b"EaTx",
    b"HeavyTestnet", b"HeavyMainnet", b"Eb", b"Ed", b"Ee",
    b"SoloTestnet", b"SoloMainnet", b"LockerTestnet", b"LockerMainnet",
    b"RpcTestnet", b"RpcSandbox", b"RpcMainnet", b"RpcMainnet2",
    b"Sa", b"Sb", b"Sc", b"Sd", b"WebSandbox", b"SoloSandbox",
    b"NvTestnet", b"NvTestnet2", b"NvMainnet", b"NvMainnet2", b"NvMainnet3",
    b"JoinMainnet", b"DummyNv",
    b"FBinSpot", b"FBinSpot2", b"FBinSpot3", b"FBinSpot4",
    b"FBinSpot5", b"FBinSpot6", b"FBinSpot7", b"FBinSpot8",
    b"FBinPerp", b"FBinPerp2",
    b"FOkexSpot", b"FOkexSpot2", b"FOkexPerp",
    b"FHuobiSpot", b"FHuobiSpot2", b"FHuobiSpot3", b"FHuobiSpot4",
    b"FHuobiPi", b"FHuobiPerp",
    b"FCobSpot", b"FKraSpot", b"FBybitSpot",
    b"ScratchDummy", b"ScratchCron", b"OBinSpot", b"FHlPerp",
    b"GaHlPerp", b"GaHlPerp2", b"GaHlPerp3",
    b"GbHlPerp", b"GbHlPerp2", b"GbHlPerp3",
    b"GcHlPerp", b"GcHlPerp2",
    b"GdHlPerp", b"GdHlPerp2",
    b"GsHlPerp", b"EaHlPerp", b"EbHlPerp",
]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise AssertionError(msg)


class NodeImage:
    """Authenticated static view of node #115 ELF sections, FDEs, and dynamic relocations."""

    def __init__(self) -> None:
        raw = (ROOT / TARGET_REL).read_bytes()
        require(len(raw) == TARGET_SIZE and digest(raw) == TARGET_SHA256, "target node #115 digest mismatch")
        self.raw = raw
        self.secs = {s["name"]: s for s in sections(raw)}
        text = self.secs[".text"]
        self.text_va = text["address"]
        self.text_off = text["offset"]
        self.text_size = text["size"]
        self.text_shift = text["offset"] - text["address"]
        self.text_bytes = raw[text["offset"] : text["offset"] + text["size"]]
        self.ro = raw[self.secs[".rodata"]["offset"] : self.secs[".rodata"]["offset"] + self.secs[".rodata"]["size"]]
        self.ro_va = self.secs[".rodata"]["address"]
        self.relro = raw[
            self.secs[".data.rel.ro"]["offset"] : self.secs[".data.rel.ro"]["offset"] + self.secs[".data.rel.ro"]["size"]
        ]
        self.relro_va = self.secs[".data.rel.ro"]["address"]
        self.got_va = self.secs[".got"]["address"]
        self.got_end = self.got_va + self.secs[".got"]["size"]

        self.frames: dict[int, int] = {}
        fde_list = []
        for frame in fde_extents(raw)[1]:
            if frame["section"] == ".text":
                a, b = frame["start"], frame["end"]
                self.frames[a] = b
                fde_list.append((a, b))
        fde_list.sort()
        self.fde_starts = [a for a, _ in fde_list]
        self.fde_ends = [b for _, b in fde_list]

        dynsym = self.secs[".dynsym"]
        dynstr = self.secs[".dynstr"]

        def dynstr_at(off: int) -> str:
            end = raw.find(b"\x00", dynstr["offset"] + off)
            return raw[dynstr["offset"] + off : end].decode("utf-8", "replace")

        def dynsym_name(idx: int) -> str:
            st_name = struct.unpack_from("<I", raw, dynsym["offset"] + idx * 24)[0]
            return dynstr_at(st_name)

        rela_dyn = self.secs[".rela.dyn"]
        self.got_by_target: dict[int, list[int]] = defaultdict(list)
        self.got_target: dict[int, int] = {}
        self.relro_relocs: dict[int, int] = {}
        for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", raw, off)
            rt = r_info & 0xFFFFFFFF
            if rt == 8:
                if self.got_va <= r_off < self.got_end:
                    self.got_by_target[r_add].append(r_off)
                    self.got_target[r_off] = r_add
                if self.relro_va <= r_off < self.relro_va + len(self.relro):
                    self.relro_relocs[r_off] = r_add

        rela_plt = self.secs[".rela.plt"]
        plt_va = self.secs[".plt"]["address"]
        self.plt_by_sym: dict[str, int] = {}
        for idx, off in enumerate(range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24)):
            _r_off, r_info, _r_add = struct.unpack_from("<QQq", raw, off)
            self.plt_by_sym[dynsym_name(r_info >> 32)] = plt_va + 16 * (idx + 1)

    def fde_of(self, va: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(self.fde_starts, va) - 1
        if i >= 0 and self.fde_starts[i] <= va < self.fde_ends[i]:
            return (self.fde_starts[i], self.fde_ends[i])
        return None

    def text_slice(self, start: int, end: int) -> bytes:
        require(self.frames.get(start) == end, f"FDE extent mismatch {hex(start)}..{hex(end)}")
        return self.raw[start + self.text_shift : end + self.text_shift]

    def find_ro_all(self, payload: bytes) -> list[int]:
        hits = []
        pos = 0
        while True:
            idx = self.ro.find(payload, pos)
            if idx == -1:
                break
            hits.append(self.ro_va + idx)
            pos = idx + 1
        return hits

    def find_str_array(self, names: list[bytes]) -> list[tuple[int, int]]:
        """Find all (&str) slice tables in .data.rel.ro matching `names` via .rela.dyn."""
        hits = []
        n0 = names[0]
        for site, ptr in sorted(self.relro_relocs.items()):
            if site + len(names) * 16 > self.relro_va + len(self.relro):
                continue
            if not (self.ro_va <= ptr < self.ro_va + len(self.ro)):
                continue
            if struct.unpack_from("<Q", self.relro, site - self.relro_va + 8)[0] != len(n0):
                continue
            if self.ro[ptr - self.ro_va : ptr - self.ro_va + len(n0)] != n0:
                continue
            ok = True
            for i, nm in enumerate(names):
                pi = self.relro_relocs.get(site + i * 16)
                li = struct.unpack_from("<Q", self.relro, site + i * 16 - self.relro_va + 8)[0]
                if pi is None or li != len(nm) or self.ro[pi - self.ro_va : pi - self.ro_va + li] != nm:
                    ok = False
                    break
            if ok:
                hits.append((site, ptr))
        return hits

    def has_ro_substr(self, fva: int, flen: int, sub: bytes) -> bool:
        body = self.text_slice(fva, fva + flen)
        for i in range(len(body) - 7):
            if body[i] in (0x48, 0x4C) and body[i + 1] == 0x8D and (body[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", body, i + 3)[0]
                dst = fva + i + 7 + disp
                if self.ro_va <= dst < self.ro_va + len(self.ro) - 40 and sub in self.ro[dst - self.ro_va : dst - self.ro_va + 40]:
                    return True
        return False


def load_obj_parser():
    mod = runpy.run_path(str(PACKETS / "RE-002-node115-sysroot-imports-link/rebuild.py"))
    return mod["V"]["Obj"]


def load_objects(deps: Path) -> tuple[dict, str, list[dict]]:
    Obj = load_obj_parser()
    objs = {}
    hashes = []
    prefixes = []
    for bin_name in ("constants_cross_cgu_codecs", "chain_ser"):
        cands = sorted(
            deps.glob(f"{bin_name}-*.{bin_name}.*.o"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        require(bool(cands), f"no {bin_name} .o files in {deps}")
        prefix = cands[0].name.split(".")[0]
        prefixes.append(prefix)
        for p in sorted(deps.glob(f"{prefix}.{bin_name}.*.o")):
            data = p.read_bytes()
            objs[p.name] = Obj("thin", p.name, data)
            hashes.append({"name": p.name, "sha256": digest(data), "bytes": len(data)})
    return objs, "+".join(prefixes), hashes


def resolve_jump_table(img: NodeImage, obj, caller_va: int, jt_shndx: int) -> int:
    raw_jt = obj.section(jt_shndx)
    cells = obj.rel.get(jt_shndx, [])
    require(len(cells) >= 2 and len(raw_jt) == 4 * len(cells) and raw_jt == bytes(len(raw_jt)), "invalid jump table")
    # Every cell in clang/rustc PIC jump table encodes (caller_va + add_i) - (table_va + 4*i)
    addends = [add for _, _, _, add in cells]
    d01 = (addends[1] - 4) - addends[0]
    choices = []
    for off in range(0, len(img.ro) - len(raw_jt) + 1, 4):
        c0, c1 = struct.unpack_from("<ii", img.ro, off)
        if c1 - c0 != d01:
            continue
        tva = img.ro_va + off
        if c0 != (caller_va + addends[0]) - tva:
            continue
        if all(
            struct.unpack_from("<i", img.ro, off + 4 * i)[0] == (caller_va + add) - (tva + 4 * i)
            for i, add in enumerate(addends)
        ):
            choices.append(tva)
    require(len(choices) == 1, f"jump table for {hex(caller_va)} not unique: {[hex(c) for c in choices]}")
    return choices[0]


def build_plan_and_link(
    img: NodeImage,
    objs: dict,
    registry_path: Path,
) -> tuple[dict, dict, bytes, list[dict]]:
    """Construct complete non-circular placement plan BEFORE checking target displacements, then verify."""
    reg = _load_sharded_registry(ROOT, registry_path)
    target_windows = sorted(
        [
            w
            for w in reg["windows"]
            if w.get("component") == "constants"
            and w.get("target") == "node115"
            and not (CGU_LO <= w["start"] <= CGU_HI)
            and not w["id"].startswith("node115-fp-i3909-constants-")
        ],
        key=lambda x: x["start"],
    )
    require(len(target_windows) == 29, f"expected 29 cross-CGU constants windows, got {len(target_windows)}")
    measured = {w["start"] for w in target_windows}

    # Step 1: Match all 29 windows to their compiled .o sections (outside relocations)
    win_objs: dict[int, tuple[str, int, str, bytes, list]] = {}
    for w in target_windows:
        va, end = w["start"], w["end"]
        tb = img.text_slice(va, end)
        require(digest(tb) == w["target_body_sha256"], f"target digest mismatch at {hex(va)}")
        found = None
        for oname, obj in objs.items():
            for sh, fs in obj.func_of.items():
                raw = obj.section(sh)
                if len(raw) != len(tb):
                    continue
                rels = obj.rel.get(sh, [])
                rd = [{"offset": a, "kind": k, "width": 4, "addend": d} for a, k, _, d in rels]
                res = compare(raw, tb, rd)
                if res["relocation_qualified"] and not res["non_relocation_difference_offsets"]:
                    sname = obj.syms[fs]["name"] if isinstance(fs, int) else fs
                    found = (oname, sh, sname, raw, rels)
                    break
            if found:
                break
        require(found is not None, f"failed to reproduce {w['id']} ({hex(va)}..{hex(end)}, {end-va} B)")
        win_objs[va] = found

    # Step 2: Independent ELF / pinned anchor discovery (ZERO peeking at measured callers!)
    # 2a. _Unwind_Resume@plt
    unwind_plt = img.plt_by_sym["_Unwind_Resume"]

    # 2b. _rjem_sdallocx from pinned RE-002-node115-thinlto-external-slots-link
    ext_raw = (ROOT / EXT_BINDINGS_REL).read_bytes()
    require(digest(ext_raw) == EXT_BINDINGS_SHA256, "external-slots bindings digest mismatch")
    ext_doc = json.loads(ext_raw)
    sdallocx_got = next(row[2] for row in ext_doc["bindings"] if row[0] == 9 and row[1] == "_rjem_sdallocx")
    require(sdallocx_got in img.got_target, "sdallocx GOT invalid")

    # 2c. alloc::string::String::from_utf8_lossy from pinned RE-002-node115-thinlto-std-vendor-census
    std_doc = json.loads((ROOT / STD_CENSUS_REL).read_text(encoding="utf-8"))
    lossy_rows = [
        r for r in std_doc["records"]
        if r.get("symbol") == "_RNvMNtCslNYArtu3iFV_5alloc6stringNtB2_6String15from_utf8_lossy"
    ]
    require(len(lossy_rows) == 1, "expected unique from_utf8_lossy in std census")
    lossy_va = lossy_rows[0]["start"]
    require(lossy_va not in measured and len(img.got_by_target[lossy_va]) == 1, "from_utf8_lossy GOT")
    lossy_got = img.got_by_target[lossy_va][0]

    # 2d. Exact .data.rel.ro variant-name tables across the entire binary
    chain_tables = img.find_str_array(CHAIN_NAMES)
    require(len(chain_tables) == 4, f"expected 4 ChainName tables, found {len(chain_tables)}")
    spot_mark_tables = img.find_str_array(SPOT_MARK_NAMES)
    require(len(spot_mark_tables) == 3, f"expected 3 SpotMarkKind tables, found {len(spot_mark_tables)}")
    aws_tables = img.find_str_array(AWS_NAMES)
    require(len(aws_tables) == 2, f"expected 2 AwsName tables, found {len(aws_tables)}")

    # Group ChainName callers into their 4 CGU clusters by 1 MiB bucket -> monotonic 1-to-1 with 4 ChainName tables
    chain_cluster_vas = sorted({w["start"] >> 20 for w in target_windows if "ChainName" in w["label"] or "[Local, Sandbox" in w["label"]})
    require(len(chain_cluster_vas) == 4, f"expected 4 ChainName caller clusters, got {chain_cluster_vas}")
    chain_table_by_cluster = {bucket: chain_tables[i][0] for i, bucket in enumerate(chain_cluster_vas)}

    # Group SpotMarkKind callers (3 exact callers) -> monotonic 1-to-1 with 3 SpotMarkKind tables
    spot_mark_callers = sorted(w["start"] for w in target_windows if "SpotMarkKind" in w["label"])
    require(len(spot_mark_callers) == 3, f"expected 3 SpotMarkKind callers, got {len(spot_mark_callers)}")
    spot_mark_table_by_va = {va: spot_mark_tables[i][0] for i, va in enumerate(spot_mark_callers)}

    # 2e. Globally unique "enum Chain" and all contiguous "LocalSandboxTestnetMainnet" blocks in .rodata
    enum_chain_hits = img.find_ro_all(b"enum Chain")
    require(len(enum_chain_hits) == 1, f"expected 1 'enum Chain' in .rodata, got {len(enum_chain_hits)}")
    enum_chain_va = enum_chain_hits[0]
    chain_str_blocks = img.find_ro_all(b"LocalSandboxTestnetMainnet")
    require(len(chain_str_blocks) >= 2, "expected LocalSandboxTestnetMainnet blocks in .rodata")

    # 2f. Helper families from already-matched outside windows in registry (disambiguated strictly by callee body)
    helper_fams = {
        "rmp_unk_var": sorted(
            w["start"]
            for w in reg["windows"]
            if w["target"] == "node115"
            and w["end"] - w["start"] == 132
            and "unknown_variant" in w.get("label", "")
            and img.has_ro_substr(w["start"], 132, b"unknown variant")
        ),
        "json_unk_var": sorted(
            w["start"]
            for w in reg["windows"]
            if w["target"] == "node115"
            and w["end"] - w["start"] == 139
            and "unknown_variant" in w.get("label", "")
            and img.has_ro_substr(w["start"], 139, b"unknown variant")
        ),
        "rawvec_142": sorted(
            w["start"]
            for w in reg["windows"]
            if w["target"] == "node115" and w["end"] - w["start"] == 142 and "RawVec" in w.get("label", "")
        ),
        "fmt_esc_552": sorted(
            w["start"]
            for w in reg["windows"]
            if w["target"] == "node115" and w["end"] - w["start"] == 552 and "format_escaped_str" in w.get("label", "")
        ),
    }
    require(len(helper_fams["rmp_unk_var"]) == 4, "expected 4 rmp unknown_variant copies")
    require(len(helper_fams["json_unk_var"]) == 5, "expected 5 json unknown_variant copies")
    target_to_fam = {d: fk for fk, vas in helper_fams.items() for d in vas}

    # Collect outside-FDE direct call/jmp witnesses across .text (strictly excluding all 29 measured windows!)
    witnesses: dict[str, list[tuple[int, int, int, int]]] = defaultdict(list)
    n = len(img.text_bytes)
    for op in (b"\xe8", b"\xe9"):
        pos = 0
        while True:
            i = img.text_bytes.find(op, pos)
            if i == -1 or i + 5 > n:
                break
            disp = struct.unpack_from("<i", img.text_bytes, i + 1)[0]
            dst = img.text_va + i + 5 + disp
            fk = target_to_fam.get(dst)
            if fk is not None:
                fde = img.fde_of(img.text_va + i)
                if fde and fde[0] not in measured:
                    witnesses[fk].append((fde[0], fde[1], img.text_va + i, dst))
            pos = i + 1

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)

    def verify_witness(fs: int, fe: int, site: int, dst: int) -> bool:
        for ins in md.disasm(img.text_slice(fs, fe), fs):
            if ins.address == site and ins.mnemonic in ("call", "jmp") and ins.op_str == hex(dst):
                return True
        return False

    def resolve_helper_for_caller(caller_va: int, fk: str) -> tuple[int, str, dict]:
        # Rule: nearest Capstone-verified outside-FDE witness within 2 MiB (same crate);
        # otherwise (crate #1 rmp_unk_var where no outside caller exists) nearest helper FDE.
        cands = sorted(witnesses[fk], key=lambda item: abs(item[0] - caller_va))
        for fs, fe, site, dst in cands:
            if abs(fs - caller_va) <= 0x200000 and verify_witness(fs, fe, site, dst):
                return dst, "outside_fde_witness", {"witness_fde": hex(fs), "witness_site": hex(site)}
        nearest_va = min(helper_fams[fk], key=lambda v: abs(v - caller_va))
        return nearest_va, "nearest_helper_fde", {"distance": abs(nearest_va - caller_va)}

    # Classify unknown_variant helper symbols directly from their compiled definitions in objs
    unk_var_kind: dict[str, str] = {}
    for _oname, _obj in objs.items():
        for _sh, _fs in _obj.func_of.items():
            _sn = _obj.syms[_fs]["name"] if isinstance(_fs, int) else _fs
            if "15unknown_variant" in _sn:
                _rnames = [_obj.syms[r[2]]["name"] for r in _obj.rel.get(_sh, []) if _obj.syms[r[2]]["name"]]
                has_rmp = any("rmp_serde" in x for x in _rnames)
                has_json = any("serde_json" in x for x in _rnames)
                if has_rmp and not has_json:
                    unk_var_kind[_sn] = "rmp_unk_var"
                elif has_json and not has_rmp:
                    unk_var_kind[_sn] = "json_unk_var"

    # Step 3: Resolve ALL 153 relocations across all 29 windows BEFORE checking target displacements!
    linked_blob = bytearray()
    records = []
    delta_windows = []
    jt_records = []
    basis_counts = Counter()
    total_placed = 0
    total_bytes = 0
    raw_before = 0
    raw_after = 0
    shift_controls_failed = 0
    alt_helper_controls_failed = 0
    table_swap_controls_failed = 0
    bitflip_controls_failed = 0

    for w in target_windows:
        va, end = w["start"], w["end"]
        oname, sh, sname, raw, rels = win_objs[va]
        obj = objs[oname]
        tb = img.text_slice(va, end)
        orig_rels = [{"offset": at, "kind": k, "width": 4, "addend": add} for at, k, _, add in rels]
        cmp_before = compare(raw, tb, orig_rels)
        require(cmp_before["relocation_qualified"], f"baseline not relocation_qualified at {hex(va)}")

        # Pre-resolve any jump table belonging to this window
        window_jts: dict[int, int] = {}
        for at, k, ix, add in rels:
            sym = obj.syms[ix]
            key = sym["shndx"]
            if k == 2 and key and not sym["value"] and obj.secname[key].startswith(".rodata") and obj.rel.get(key):
                if key not in window_jts:
                    tva = resolve_jump_table(img, obj, va, key)
                    window_jts[key] = tva
                    jt_records.append({"owner_va": hex(va), "table_va": hex(tva), "entries": len(obj.rel[key])})
        window_jt_va = next(iter(window_jts.values()), None)

        placed_code = bytearray(raw)
        placed_fields = []

        for at, k, ix, add in rels:
            sym = obj.syms[ix]
            require(raw[at : at + 4] == b"\x00\x00\x00\x00", f"non-zero source reloc slot at {hex(va)}+{at}")
            sname_r = sym["name"]
            shndx = sym["shndx"]
            secname = obj.secname[shndx] if shndx else "<UND>"

            dst_va = None
            basis = None
            meta: dict = {}

            if k == 4 and sname_r == "_Unwind_Resume":
                dst_va, basis = unwind_plt, "plt_dynsym"
            elif k == 9 and sname_r == "_rjem_sdallocx":
                dst_va, basis = sdallocx_got, "pinned_external_slot"
            elif k == 9 and "from_utf8_lossy" in sname_r:
                dst_va, basis = lossy_got, "pinned_std_census_got"
            elif k == 4:
                eff_sym = sname_r or secname
                # Identify helper family from compiled .o symbol name / compiled callee definition
                if sname_r in unk_var_kind:
                    fk = unk_var_kind[sname_r]
                    dst_va, basis, meta = resolve_helper_for_caller(va, fk)
                    meta["family"] = fk
                elif "15unknown_variant" in eff_sym and "rmp_serde" in eff_sym:
                    dst_va, basis, meta = resolve_helper_for_caller(va, "rmp_unk_var")
                    meta["family"] = "rmp_unk_var"
                elif "15unknown_variant" in eff_sym and "serde_json" in eff_sym:
                    dst_va, basis, meta = resolve_helper_for_caller(va, "json_unk_var")
                    meta["family"] = "json_unk_var"
                elif "do_reserve_and_handle" in eff_sym or "grow_one" in eff_sym or "RawVec" in eff_sym:
                    dst_va, basis, meta = resolve_helper_for_caller(va, "rawvec_142")
                    meta["family"] = "rawvec_142"
                elif "format_escaped_str" in eff_sym:
                    dst_va, basis, meta = resolve_helper_for_caller(va, "fmt_esc_552")
                    meta["family"] = "fmt_esc_552"
            elif k == 2 and shndx in window_jts:
                dst_va, basis = window_jts[shndx], "jump_table"
            elif k == 2 and secname.startswith(".data.rel.ro"):
                sbytes = obj.section(shndx)
                srels = obj.rel.get(shndx, [])
                if len(sbytes) == 79 * 16 and len(srels) == 79:
                    require(window_jt_va is not None, "AwsName table requires jump table anchor")
                    # Pick the AwsName table whose "Ec" string lies closest to this function's jump table
                    dst_va = min(aws_tables, key=lambda t: abs(t[1] - window_jt_va))[0]
                    basis = "relro_aws_table_by_rodata_anchor"
                    meta["alt_tables"] = [t[0] for t in aws_tables if t[0] != dst_va]
                elif len(sbytes) == 4 * 16 and len(srels) == 4:
                    dst_va = chain_table_by_cluster[va >> 20]
                    basis = "relro_chain_table_monotonic"
                    meta["alt_tables"] = [t[0] for t in chain_tables if t[0] != dst_va]
                elif len(sbytes) == 3 * 16 and len(srels) == 3:
                    dst_va = spot_mark_table_by_va[va]
                    basis = "relro_spot_mark_table_monotonic"
                    meta["alt_tables"] = [t[0] for t in spot_mark_tables if t[0] != dst_va]
            elif k == 2 and secname.startswith(".rodata"):
                sbytes = obj.section(shndx)
                pos = sym["value"]
                sz = sym["size"] or (len(sbytes) - pos)
                payload = sbytes[pos : pos + sz]
                if payload == b"enum Chain":
                    dst_va, basis = enum_chain_va, "rodata_literal_unique"
                elif payload in CHAIN_NAMES:
                    require(window_jt_va is not None, "ChainName serialize string requires jump table anchor")
                    blk = min(chain_str_blocks, key=lambda bva: abs(bva - window_jt_va))
                    offset_in_blk = b"LocalSandboxTestnetMainnet".index(payload)
                    dst_va = blk + offset_in_blk
                    basis = "rodata_chain_block_nearest_jt"
                    meta["alt_blocks"] = [bva + offset_in_blk for bva in chain_str_blocks if bva != blk]

            require(dst_va is not None and basis is not None, f"unresolved reloc at {hex(va)}+{at} k={k} sec={secname} sym={sname_r}")
            disp = dst_va + add - (va + at)
            struct.pack_into("<i", placed_code, at, disp)
            pf = {
                "offset": at,
                "kind": k,
                "addend": add,
                "destination": dst_va,
                "basis": basis,
                "symbol": sname_r or secname,
            }
            if meta:
                pf["meta"] = {mk: mv for mk, mv in meta.items() if mk not in ("alt_tables", "alt_blocks")}
            placed_fields.append((pf, meta))
            basis_counts[basis] += 1

        placed_bytes = bytes(placed_code)
        # MUST be 100.00% raw-equal (ZERO residual relocations!)
        cmp_after = compare(placed_bytes, tb, [])
        require(
            cmp_after["raw_equal"] and cmp_after["relocation_qualified"] and not cmp_after["raw_difference_offsets"],
            f"expected 100% raw-equal at {hex(va)} ({w['id']}), diffs={cmp_after['raw_difference_offsets']}",
        )

        # Negative Control 1: Reversibility (zeroing every placed 4-byte field recovers exact compiled .o bytes)
        rev = bytearray(placed_bytes)
        for pf, _ in placed_fields:
            rev[pf["offset"] : pf["offset"] + 4] = b"\x00\x00\x00\x00"
        require(bytes(rev) == raw, f"reversibility failed at {hex(va)}")

        # Negative Control 2: Shifting every placed displacement by +8 MUST fail!
        for pf, meta in placed_fields:
            mut = bytearray(placed_bytes)
            orig_d = struct.unpack_from("<i", mut, pf["offset"])[0]
            struct.pack_into("<i", mut, pf["offset"], orig_d + 8)
            require(not compare(bytes(mut), tb, [])["raw_equal"], f"+8 shift passed at {hex(va)}+{pf['offset']}")
            shift_controls_failed += 1

            # Negative Control 3: Every alternative helper copy MUST fail!
            if "family" in meta:
                for alt in helper_fams[meta["family"]]:
                    if alt == pf["destination"]:
                        continue
                    mut2 = bytearray(placed_bytes)
                    struct.pack_into("<i", mut2, pf["offset"], alt + pf["addend"] - (va + pf["offset"]))
                    require(not compare(bytes(mut2), tb, [])["raw_equal"], f"alt helper {hex(alt)} passed at {hex(va)}+{pf['offset']}")
                    alt_helper_controls_failed += 1

            # Negative Control 4: Every alternative .data.rel.ro table or .rodata string block MUST fail!
            for alt in meta.get("alt_tables", []) + meta.get("alt_blocks", []):
                mut3 = bytearray(placed_bytes)
                struct.pack_into("<i", mut3, pf["offset"], alt + pf["addend"] - (va + pf["offset"]))
                require(not compare(bytes(mut3), tb, [])["raw_equal"], f"alt table/block {hex(alt)} passed at {hex(va)}+{pf['offset']}")
                table_swap_controls_failed += 1

        # Negative Control 5: Single-bit flip in byte 0 MUST fail!
        mut_bf = bytearray(placed_bytes)
        mut_bf[0] ^= 1
        require(not compare(bytes(mut_bf), tb, [])["raw_equal"], f"1-bit corruption passed at {hex(va)}")
        bitflip_controls_failed += 1

        off_blob = len(linked_blob)
        linked_blob.extend(placed_bytes)
        total_placed += len(placed_fields)
        total_bytes += len(tb)
        raw_before += cmp_before["raw_equal_bytes"]
        raw_after += cmp_after["raw_equal_bytes"]

        records.append(
            {
                "id": w["id"],
                "label": w["label"],
                "component": "constants",
                "start": va,
                "end": end,
                "length": end - va,
                "object": oname,
                "symbol": sname,
                "source_offset": off_blob,
                "raw_compiled_sha256": digest(raw),
                "source_body_sha256": digest(placed_bytes),
                "target_body_sha256": w["target_body_sha256"],
                "raw_equal_before": cmp_before["raw_equal_bytes"],
                "raw_equal_after": cmp_after["raw_equal_bytes"],
                "raw_equal": True,
                "placed_count": len(placed_fields),
                "residual_count": 0,
                "placed_fields": [pf for pf, _ in placed_fields],
                "relocations": [],
            }
        )

        packet_rel = str(HERE.relative_to(ROOT))
        prior = {k: v for k, v in w.items() if k != "prior_candidate"}
        new_entry = {
            "id": w["id"],
            "label": w["label"],
            "component": "constants",
            "target": "node115",
            "start": va,
            "end": end,
            "target_body_sha256": w["target_body_sha256"],
            "source": {
                "path": f"{packet_rel}/linked-code.bin",
                "encoding": "binary",
                "offset": off_blob,
                "length": end - va,
                "body_sha256": digest(placed_bytes),
            },
            "source_kind": "first-party clean-room rebuild (all relocations placed)",
            "boundary_basis": (
                "Exact node #115 .text FDE rebuilt with rustc 1.95.0 ThinLTO + tikv-jemallocator "
                f"and {len(placed_fields)}/{len(placed_fields)} independently derived relocation placements (raw-equal)"
            ),
            "evidence": f"{packet_rel}/linked-comparison.json",
            "relocations": None,
            "prior_candidate": prior,
        }
        if "dependency" in w:
            new_entry["dependency"] = w["dependency"]
        delta_windows.append(new_entry)

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    comparison = {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": 3909,
        "component": "constants",
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "rustc_version": rustc_ver,
        "summary": {
            "windows_processed": len(records),
            "total_bytes": total_bytes,
            "raw_equal_bytes_before": raw_before,
            "raw_equal_bytes_after": raw_after,
            "newly_raw_equal_windows": len(records),
            "partial_windows_remaining": 0,
            "placed_relocations": total_placed,
            "residual_relocations": 0,
            "placement_basis_counts": dict(sorted(basis_counts.items())),
            "negative_controls": {
                "reversibility_windows_verified": len(records),
                "plus8_shift_controls_failed": shift_controls_failed,
                "alt_helper_controls_failed": alt_helper_controls_failed,
                "table_and_block_swap_controls_failed": table_swap_controls_failed,
                "one_bit_corruption_controls_failed": bitflip_controls_failed,
            },
        },
        "records": records,
    }
    predictions = {
        "target_sha256": TARGET_SHA256,
        "anchors": {
            "unwind_resume_plt": hex(unwind_plt),
            "sdallocx_got": hex(sdallocx_got),
            "from_utf8_lossy_got": hex(lossy_got),
            "enum_chain_rodata": hex(enum_chain_va),
            "chain_str_blocks": [hex(x) for x in chain_str_blocks],
            "chain_tables": [{"table_va": hex(t), "first_str_va": hex(p)} for t, p in chain_tables],
            "spot_mark_tables": [{"table_va": hex(t), "first_str_va": hex(p)} for t, p in spot_mark_tables],
            "aws_tables": [{"table_va": hex(t), "first_str_va": hex(p)} for t, p in aws_tables],
            "helper_families": {fk: [hex(x) for x in vas] for fk, vas in helper_fams.items()},
            "jump_tables": jt_records,
        },
    }
    return comparison, predictions, bytes(linked_blob), delta_windows


def check_committed(img: NodeImage) -> dict:
    """Fast offline verification of committed linked-code.bin + linked-comparison.json against node #115."""
    comp = json.loads((HERE / "linked-comparison.json").read_text(encoding="utf-8"))
    blob = (HERE / "linked-code.bin").read_bytes()
    require(comp["target_sha256"] == TARGET_SHA256, "target sha256 mismatch")
    shift_checked = 0
    for rec in comp["records"]:
        va, end = rec["start"], rec["end"]
        tb = img.text_slice(va, end)
        require(digest(tb) == rec["target_body_sha256"], f"target digest mismatch at {hex(va)}")
        code = blob[rec["source_offset"] : rec["source_offset"] + rec["length"]]
        require(digest(code) == rec["source_body_sha256"], f"source digest mismatch at {hex(va)}")
        require(code == tb and rec["raw_equal"] and not rec["relocations"], f"not raw-equal at {hex(va)}")
        rev = bytearray(code)
        for pf in rec["placed_fields"]:
            rev[pf["offset"] : pf["offset"] + 4] = b"\x00\x00\x00\x00"
        require(digest(bytes(rev)) == rec["raw_compiled_sha256"], f"reversibility failed at {hex(va)}")
        for pf in rec["placed_fields"]:
            mut = bytearray(code)
            orig_d = struct.unpack_from("<i", mut, pf["offset"])[0]
            struct.pack_into("<i", mut, pf["offset"], orig_d + 8)
            require(bytes(mut) != tb, f"+8 shift passed at {hex(va)}+{pf['offset']}")
            shift_checked += 1
        mut_bf = bytearray(code)
        mut_bf[0] ^= 1
        require(bytes(mut_bf) != tb, f"1-bit corruption passed at {hex(va)}")
    require(shift_checked == comp["summary"]["placed_relocations"], "shift count mismatch")
    return comp["summary"]


def main() -> None:
    ap = argparse.ArgumentParser(description="RE-015 cross-CGU constants codec relocation placement")
    ap.add_argument("--objects", type=Path, help="Path to ThinLTO target/release/deps directory")
    ap.add_argument("--registry", type=Path, default=ROOT / "research/byte-windows.json")
    ap.add_argument("--write", action="store_true", help="Write linked-code.bin, linked-comparison.json, predictions.json")
    ap.add_argument("--delta-out", type=Path, help="Write byte-windows delta JSON to this path")
    ap.add_argument("--check", action="store_true", help="Verify committed outputs against node #115 ELF")
    args = ap.parse_args()

    img = NodeImage()
    if args.check:
        print(json.dumps(check_committed(img), indent=2, sort_keys=True))
        return

    require(args.objects is not None, "--objects required")
    objs, prefix, obj_hashes = load_objects(args.objects)
    comparison, predictions, blob, delta_windows = build_plan_and_link(img, objs, args.registry)
    predictions["objects"] = obj_hashes
    predictions["thinlto_prefix"] = prefix

    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    pred_bytes = (json.dumps(predictions, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if args.write:
        (HERE / "linked-code.bin").write_bytes(blob)
        (HERE / "linked-comparison.json").write_bytes(comp_bytes)
        (HERE / "predictions.json").write_bytes(pred_bytes)
    else:
        require((HERE / "linked-code.bin").read_bytes() == blob, "linked-code.bin differs")
        require((HERE / "linked-comparison.json").read_bytes() == comp_bytes, "linked-comparison.json differs")
        require((HERE / "predictions.json").read_bytes() == pred_bytes, "predictions.json differs")

    if args.delta_out is not None:
        packet_rel = str(HERE.relative_to(ROOT))
        delta = {
            "schema_version": 1,
            "work_item": HERE.name,
            "issue": 3909,
            "operation": "upsert",
            "evidence_sha256": {
                f"{packet_rel}/linked-code.bin": digest(blob),
                f"{packet_rel}/linked-comparison.json": digest(comp_bytes),
            },
            "windows": delta_windows,
        }
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(json.dumps(comparison["summary"], indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
