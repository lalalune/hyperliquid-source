#!/usr/bin/env python3
"""RE-010 #3919: clean-room rebuild and verification for node #115 exchange outcome
template functions 0x448df70 (question, 1,077 B) and 0x448ec10 (register_template, 875 B).

Static analysis and offline compilation only; artifacts/node/115/hl-node is read-only
and is never executed. bodies.bin stores raw unlinked compiled object bytes (00000000
in every 4-byte RELA field; zero bytes copied or patched from node #115).
"""
import argparse
import copy
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

NODE_REL = "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = "research/work-items/RE-010-i3919-exchange-outcome-template-448df70"

ELF_TYPE_NAMES = {
    2: "R_X86_64_PC32",
    4: "R_X86_64_PLT32",
    9: "R_X86_64_GOTPCREL",
}

T = "exchange_outcome_template::tpl::Template"
B = "exchange_outcome_template::tpl::Built"
A = "exchange_outcome_template::tpl::Args"
E = "exchange_outcome_template::DexError"

SEARCH_TREE = (
    "<alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Immut, "
    f"alloc::string::String, {T}, alloc::collections::btree::node::marker::LeafOrInternal>>"
    "::search_tree::<alloc::string::String>"
)
BSEARCH = (
    f"<alloc::collections::vec_deque::VecDeque<(alloc::string::String, {T})>>::binary_search_by::"
    f"<<node115_base::l1_map::L1Map<alloc::string::String, {T}>>::get::{{closure#0}}>"
)
L1_INSERT = f"<node115_base::l1_map::L1Map<alloc::string::String, {T}>>::insert"
TRY_PROCESS = (
    f"core::iter::adapters::try_process::<core::iter::adapters::map::Map<core::slice::iter::Iter<{A}>, "
    f"exchange_outcome_template::tpl::question::{{closure#0}}>, {B}, core::result::Result<core::convert::Infallible, {E}>, "
    f"<core::result::Result<alloc::vec::Vec<{B}>, {E}> as core::iter::traits::collect::FromIterator<"
    f"core::result::Result<{B}, {E}>>>::from_iter<core::iter::adapters::map::Map<core::slice::iter::Iter<{A}>, "
    f"exchange_outcome_template::tpl::question::{{closure#0}}>>::{{closure#0}}, alloc::vec::Vec<{B}>>"
)

# Each site: (offset, elf_type, check_kind, expected_symbol_or_bytes, target_va, target_section, provenance, extra)
QUESTION_SITES = [
    (74, 4, "call", SEARCH_TREE, 0x35BEE20, ".text", "target_filled_text_callee", None),
    (111, 4, "call", BSEARCH, 0x455C510, ".text", "target_filled_text_callee", None),
    (174, 2, "str", b"invalid template id", 0x7D06AF, ".rodata", "content_verified_rodata", None),
    (202, 4, "call", f"core::ptr::drop_in_place::<{E}>", 0x44E0810, ".text", "target_filled_text_callee", None),
    (240, 4, "call", "exchange_outcome_template::tpl::check", 0x4491D50, ".text", "target_filled_text_callee", None),
    (281, 4, "call", "exchange_outcome_template::tpl::expand", 0x4491460, ".text", "target_filled_text_callee", None),
    (308, 9, "got", "_rjem_sdallocx", 0x64DF4A0, ".got", "target_filled_got_relative", 0x635DE30),
    (383, 4, "call", TRY_PROCESS, 0x3D5C460, ".text", "target_filled_text_callee", None),
    (440, 4, "call", "exchange_outcome_template::tpl::build", 0x44917E0, ".text", "target_filled_text_callee", None),
    (451, 9, "got", "_rjem_malloc", 0x64DF480, ".got", "target_filled_got_relative", 0x6355830),
    (470, 2, "str", b"template fallback", 0x7D25FF, ".rodata", "content_verified_rodata", None),
    (488, 9, "got", "_rjem_malloc", 0x64DF480, ".got", "target_filled_got_relative", 0x6355830),
    (694, 2, "str", b"invalid template id", 0x7D06AF, ".rodata", "content_verified_rodata", None),
    (726, 2, "str", b"template is not a question template", 0x7D25DC, ".rodata", "content_verified_rodata", None),
    (839, 2, "str", b"name too long", 0x7D26D2, ".rodata", "content_verified_rodata", None),
    (976, 9, "got", "alloc::raw_vec::handle_error", 0x64DF498, ".got", "target_filled_got_relative", 0x141E264),
    (994, 9, "got", "alloc::raw_vec::handle_error", 0x64DF498, ".got", "target_filled_got_relative", 0x141E264),
    (1015, 9, "got", "_rjem_sdallocx", 0x64DF4A0, ".got", "target_filled_got_relative", 0x635DE30),
    (1028, 4, "call", f"core::ptr::drop_in_place::<{B}>", 0x44E4F90, ".text", "target_filled_text_callee", None),
    (1041, 4, "call", f"core::ptr::drop_in_place::<alloc::vec::Vec<{B}>>", 0x44DEDA0, ".text", "target_filled_text_callee", None),
    (1049, 4, "plt_import", "_Unwind_Resume", 0x63F0A50, ".plt", "predicted_dynamic_plt", (0x64EE178, "_Unwind_Resume")),
    (1065, 4, "call", f"core::ptr::drop_in_place::<alloc::vec::Vec<{B}>>", 0x44DEDA0, ".text", "target_filled_text_callee", None),
    (1073, 4, "plt_import", "_Unwind_Resume", 0x63F0A50, ".plt", "predicted_dynamic_plt", (0x64EE178, "_Unwind_Resume")),
]

REGISTER_SITES = [
    (54, 4, "call", "exchange_outcome_template::tpl::check_new_ids", 0x448E3B0, ".text", "target_filled_text_callee", None),
    (125, 4, "call", "exchange_outcome_template::tpl::check_keywords", 0x4492F10, ".text", "target_filled_text_callee", None),
    (266, 4, "call", L1_INSERT, 0x3CE1B50, ".text", "target_filled_text_callee", None),
    (289, 4, "call", f"core::ptr::drop_in_place::<{T}>", 0x44E3B70, ".text", "target_filled_text_callee", None),
    (365, 4, "call", f"core::ptr::drop_in_place::<{T}>", 0x44E3B70, ".text", "target_filled_text_callee", None),
    (385, 9, "got", "_rjem_sdallocx", 0x64DF4A0, ".got", "target_filled_got_relative", 0x635DE30),
    (450, 4, "call", SEARCH_TREE, 0x35BEE20, ".text", "target_filled_text_callee", None),
    (573, 2, "str", b"invalid template side name", 0x7D266F, ".rodata", "content_verified_rodata", None),
    (601, 4, "call", BSEARCH, 0x455C510, ".text", "target_filled_text_callee", None),
    (656, 2, "str", b"invalid template id", 0x7D06AF, ".rodata", "content_verified_rodata", None),
    (684, 4, "call", f"core::ptr::drop_in_place::<{E}>", 0x44E0810, ".text", "target_filled_text_callee", None),
    (706, 2, "str", b"parent template is not a question template", 0x7D2689, ".rodata", "content_verified_rodata", None),
    (730, 2, "str", b"invalid template id", 0x7D06AF, ".rodata", "content_verified_rodata", None),
    (837, 4, "call", f"core::ptr::drop_in_place::<{T}>", 0x44E3B70, ".text", "target_filled_text_callee", None),
    (857, 9, "got", "_rjem_sdallocx", 0x64DF4A0, ".got", "target_filled_got_relative", 0x635DE30),
    (865, 4, "plt_import", "_Unwind_Resume", 0x63F0A50, ".plt", "predicted_dynamic_plt", (0x64EE178, "_Unwind_Resume")),
    (871, 9, "got", "core::panicking::panic_in_cleanup", 0x64DF4C0, ".got", "target_filled_got_relative", 0x1680CAB),
]

FUNCS = [
    dict(
        id="node115-exchange-outcome-question-template-448df70",
        key="question",
        symbol="exchange_outcome_template::tpl::question",
        start=0x448DF70,
        end=0x448E3A5,
        length=1077,
        label=(
            "outcome deploy: question outcome template check (0x448df70): L1Map<String, Template> "
            "lookup (eager ok_or invalid template id), Question role check, check 0x4491d50, "
            "expanded name <= 70 bytes, named child loop 0x3d5c460, build 0x44917e0, fallback strings [stand-in types]"
        ),
        sites=QUESTION_SITES,
    ),
    dict(
        id="node115-exchange-outcome-register-template-448ec10",
        key="register_template",
        symbol="exchange_outcome_template::tpl::register_template",
        start=0x448EC10,
        end=0x448EF7B,
        length=875,
        label=(
            "outcome deploy: register outcome template (0x448ec10): check_new_ids 0x448e3b0, "
            "role check (Question / Named parent lookup + Question check / Standalone side length "
            "overflow-checked saturating_add <= 100), check_keywords 0x4492f10, L1Map::insert 0x3ce1b50 [stand-in types]"
        ),
        sites=REGISTER_SITES,
    ),
]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    proc = subprocess.run(
        ["c++filt", "-i"],
        input="\n".join(names),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.split("\n")[: len(names)]


class TargetBinary:
    def __init__(self, path):
        self.data = path.read_bytes()
        require(sha256_hex(self.data) == NODE_SHA256, "node #115 SHA-256 mismatch")
        self.elf = ELFFile(io.BytesIO(self.data))
        self.segs = [
            (s["p_vaddr"], s["p_vaddr"] + s["p_filesz"], s["p_offset"])
            for s in self.elf.iter_segments()
            if s["p_type"] == "PT_LOAD"
        ]
        self.secs = [
            (s.name, s["sh_addr"], s["sh_addr"] + s["sh_size"])
            for s in self.elf.iter_sections()
            if s["sh_addr"] > 0
        ]
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(self.data)[1]}
        self.dyn_rels = {}
        for s in self.elf.iter_sections():
            if s["sh_type"] == "SHT_RELA":
                st = self.elf.get_section(s["sh_link"])
                for r in s.iter_relocations():
                    sym = st.get_symbol(r["r_info_sym"])
                    self.dyn_rels[r["r_offset"]] = (r["r_info_type"], r["r_addend"], sym.name)
        self.uc_target = uc.load_target()

    def read_va(self, va, size):
        for start, end, off in self.segs:
            if start <= va and va + size <= end:
                return self.data[off + (va - start) : off + (va - start) + size]
        raise ValueError(f"VA out of PT_LOAD: {va:#x}+{size}")

    def section_of(self, va):
        for name, start, end in self.secs:
            if start <= va < end:
                return name
        raise ValueError(f"VA outside mapped sections: {va:#x}")

    def decode_plt_got(self, plt_va):
        pb = self.read_va(plt_va, 16)
        if pb[:2] == b"\xff\x25":
            disp = struct.unpack_from("<i", pb, 2)[0]
            return plt_va + 6 + disp
        if pb[:4] == b"\xf3\x0f\x1e\xfa" and pb[4:6] == b"\xff\x25":
            disp = struct.unpack_from("<i", pb, 6)[0]
            return plt_va + 10 + disp
        raise ValueError(f"unrecognized PLT stub at {plt_va:#x}")


def extract_symbol(obj_bytes, elf, sym):
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    sec = elf.get_section(idx)
    body = sec.data()[pos : pos + size]
    edges = []
    for s in elf.iter_sections():
        if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx:
            st = elf.get_section(s["sh_link"])
            for r in s.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    tsym = st.get_symbol(r["r_info_sym"])
                    tname, rdata = tsym.name, b""
                    held = elf.get_section(tsym["st_shndx"]) if tsym["st_shndx"] != "SHN_UNDEF" else None
                    if tsym["st_info"]["type"] == "STT_SECTION" and held["sh_flags"] & 4:
                        hits = [
                            x.name
                            for x in st.iter_symbols()
                            if x["st_shndx"] == tsym["st_shndx"]
                            and x["st_info"]["type"] == "STT_FUNC"
                            and x["st_value"] == r["r_addend"] + 4
                        ]
                        require(len(hits) == 1, "section call target ambiguous")
                        tname = hits[0]
                    elif tsym["st_info"]["type"] == "STT_SECTION" or tname.startswith(".LCPI"):
                        at = tsym["st_value"] + r["r_addend"] + 4
                        width = 96 if tsym["st_info"]["type"] == "STT_SECTION" else (held["sh_entsize"] or 8)
                        rdata = held.data()[at : at + width]
                        tname = "data:" + held.name
                    edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], tname, rdata))
    edges.sort()
    dnames = demangle([e[3] for e in edges])
    relocs = [
        (off, rtype, addend, raw, dem.split(".llvm.")[0], rdata)
        for (off, rtype, addend, raw, rdata), dem in zip(edges, dnames)
    ]
    uc_obj = uc.Object(obj_bytes)
    frame = uc_obj.frame(idx, pos)
    require(frame is not None, f"missing .eh_frame FDE for section {idx} offset {pos}")
    return body, relocs, frame


def build_once(pass_label):
    with tempfile.TemporaryDirectory(prefix=f"hl-outcome-tpl-{pass_label}-") as tmp:
        env = dict(os.environ)
        env["CARGO_HOME"] = str(Path(tmp) / "home")
        env["CARGO_TARGET_DIR"] = str(Path(tmp) / "target")
        env["CARGO_INCREMENTAL"] = "0"
        env["CARGO_NET_OFFLINE"] = "true"
        env["COLUMNS"] = "120"
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        if not env.get("JEMALLOC_OVERRIDE"):
            sys_jem = Path("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2")
            if sys_jem.is_file():
                env["JEMALLOC_OVERRIDE"] = str(sys_jem)
        cmd = [
            "cargo",
            "+1.95.0",
            "rustc",
            "-q",
            "--offline",
            "--locked",
            "--release",
            "--bin",
            "exchange_outcome_template",
            "--",
            "-Csave-temps",
            "-Clinker=true",
            "-Csymbol-mangling-version=v0",
        ]
        print(f"build[{pass_label}]:", " ".join(cmd), flush=True)
        res = subprocess.run(cmd, cwd=HERE / "harness", env=env, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"cargo build failed ({res.returncode}):\n{res.stderr}")
        deps = Path(tmp) / "target/release/deps"
        found = {}
        for obj_path in sorted(deps.glob("exchange_outcome_template-*.rcgu.o")):
            data = obj_path.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            st = elf.get_section_by_name(".symtab")
            funcs = [
                s
                for s in st.iter_symbols()
                if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"
            ]
            for sym, dname in zip(funcs, demangle([s.name for s in funcs])):
                clean = dname.split(".llvm.")[0]
                for fn in FUNCS:
                    if clean == fn["symbol"]:
                        require(fn["key"] not in found, f"ambiguous symbol {fn['key']}")
                        found[fn["key"]] = extract_symbol(data, elf, sym)
        require(sorted(found) == sorted(f["key"] for f in FUNCS), "missing compiled function")
        return found


def verify_function(fn, body, relocs, frame, target):
    start, end, length = fn["start"], fn["end"], fn["length"]
    require(target.fdes.get(start) == end, f"{fn['key']}: FDE extent mismatch in node #115")
    require(len(body) == length, f"{fn['key']}: compiled length {len(body)} != {length}")
    tgt = target.read_va(start, length)
    sites = fn["sites"]
    require(len(relocs) == len(sites), f"{fn['key']}: relocation count {len(relocs)} != {len(sites)}")

    mask = set()
    records = []
    for got, want in zip(relocs, sites):
        off, rtype, addend, _raw, dem, rdata = got
        w_off, w_type, kind, expected, dst_va, dst_sec, prov, extra = want
        require(off == w_off, f"{fn['key']}: reloc offset {off} != {w_off}")
        require(rtype == w_type, f"{fn['key']}: reloc type {rtype} != {w_type} at +{off}")
        require(addend == -4, f"{fn['key']}: reloc addend {addend} != -4 at +{off}")
        require(body[off : off + 4] == b"\x00\x00\x00\x00", f"{fn['key']}: non-zero unlinked RELA slot at +{off}")
        for k in range(4):
            require(off + k not in mask, f"{fn['key']}: overlapping reloc at +{off+k}")
            mask.add(off + k)

        disp = struct.unpack_from("<i", tgt, off)[0]
        got_dst = start + off + 4 + disp
        require(got_dst == dst_va, f"{fn['key']}: target VA {got_dst:#x} != {dst_va:#x} at +{off}")
        got_sec = target.section_of(got_dst)
        require(got_sec == dst_sec, f"{fn['key']}: section {got_sec} != {dst_sec} at +{off}")

        entry = {
            "offset": off,
            "width": 4,
            "type": rtype,
            "elf_type": ELF_TYPE_NAMES[rtype],
            "addend": addend,
            "check_kind": kind,
            "provenance": prov,
            "compiled_symbol": dem,
            "target_va": hex(dst_va),
            "target_section": dst_sec,
        }
        if kind == "str":
            require(rdata[: len(expected)] == expected, f"{fn['key']}: compiled rodata mismatch at +{off}")
            tgt_bytes = target.read_va(dst_va, len(expected))
            require(tgt_bytes == expected, f"{fn['key']}: node #115 rodata literal mismatch at {dst_va:#x}")
            entry["expected_utf8"] = expected.decode("utf-8")
        elif kind == "call":
            require(dem == expected, f"{fn['key']}: callee symbol {dem!r} != {expected!r} at +{off}")
            require(dst_va in target.fdes, f"{fn['key']}: target callee {dst_va:#x} has no FDE")
        elif kind == "got":
            require(dem == expected, f"{fn['key']}: GOT symbol {dem!r} != {expected!r} at +{off}")
            dyn = target.dyn_rels.get(dst_va)
            require(dyn == (8, extra, ""), f"{fn['key']}: GOT slot {dst_va:#x} dyn={dyn} != (8, {extra:#x}, '')")
            entry["target_got_relative_addend"] = hex(extra)
        elif kind == "plt_import":
            require(dem == expected, f"{fn['key']}: PLT symbol {dem!r} != {expected!r} at +{off}")
            got_va, sym_name = extra
            decoded_got = target.decode_plt_got(dst_va)
            require(decoded_got == got_va, f"{fn['key']}: PLT->GOT {decoded_got:#x} != {got_va:#x}")
            dyn = target.dyn_rels.get(got_va)
            require(dyn == (7, 0, sym_name), f"{fn['key']}: PLT GOT {got_va:#x} dyn={dyn} != (7, 0, {sym_name!r})")
            entry["target_plt_got_va"] = hex(got_va)
            entry["target_plt_symbol"] = sym_name
        else:
            raise ValueError(f"unknown check kind {kind}")
        records.append(entry)

    non_reloc_diffs = [i for i in range(length) if i not in mask and body[i] != tgt[i]]
    require(not non_reloc_diffs, f"{fn['key']}: {len(non_reloc_diffs)} non-relocation byte diffs: {non_reloc_diffs[:8]}")

    tgt_frame = target.uc_target.frame(start)
    cause = uc.cause(frame, tgt_frame)
    require(cause in ("equal", "padding"), f"{fn['key']}: unwind mismatch ({cause})")
    digest = ur.frame_digest(frame)
    fde_b, lsda_b = ur.frame_sizes(tgt_frame)
    unwind_rec = {
        "result": cause,
        "record": digest,
        "fde_bytes": fde_b,
        "lsda_bytes": lsda_b,
        "evidence": f"{PACKET_REL}/records.json",
        "harness": f"{PACKET_REL}/harness",
        "symbol": fn["symbol"],
    }
    ur.validate_unwind_record(unwind_rec, start, target.uc_target)

    return {
        "id": fn["id"],
        "key": fn["key"],
        "symbol": fn["symbol"],
        "label": fn["label"],
        "start": start,
        "start_hex": hex(start),
        "end": end,
        "end_hex": hex(end),
        "length": length,
        "target_body_sha256": sha256_hex(tgt),
        "compiled_body_sha256": sha256_hex(body),
        "relocation_count": len(records),
        "relocation_bytes": len(mask),
        "non_relocation_bytes": length - len(mask),
        "equal_non_relocation_bytes": length - len(mask),
        "non_relocation_diffs": 0,
        "relocations": records,
        "unwind": unwind_rec,
    }


def verify_committed_records(bodies_bytes, doc, target):
    require(doc.get("target_sha256") == NODE_SHA256, "records target_sha256 mismatch")
    require(doc.get("bodies_sha256") == sha256_hex(bodies_bytes), "bodies.bin SHA-256 mismatch")
    fns = doc.get("functions")
    require(isinstance(fns, list) and len(fns) == len(FUNCS), "functions list mismatch")
    for fn_spec, rec in zip(FUNCS, fns):
        start, end, length = fn_spec["start"], fn_spec["end"], fn_spec["length"]
        require(rec["start"] == start and rec["end"] == end and rec["length"] == length, "extent mismatch")
        require(target.fdes.get(start) == end, "FDE mismatch")
        off = rec["bodies_offset"]
        body = bodies_bytes[off : off + length]
        require(len(body) == length, "body slice truncated")
        require(sha256_hex(body) == rec["compiled_body_sha256"], "compiled_body_sha256 mismatch")
        tgt = target.read_va(start, length)
        require(sha256_hex(tgt) == rec["target_body_sha256"], "target_body_sha256 mismatch")

        rels = rec["relocations"]
        sites = fn_spec["sites"]
        require(len(rels) == len(sites), f"{fn_spec['key']}: relocation count mismatch")
        mask = set()
        for r, want in zip(rels, sites):
            ro, rt, kind, expected, dst_va, dst_sec, prov, extra = want
            require(r["offset"] == ro and r["width"] == 4 and r["type"] == rt and r["addend"] == -4,
                    f"{fn_spec['key']}: relocation field mismatch at +{ro}")
            require(r["provenance"] == prov and r["target_va"] == hex(dst_va) and r["target_section"] == dst_sec,
                    f"{fn_spec['key']}: relocation metadata mismatch at +{ro}")
            require(body[ro : ro + 4] == b"\x00\x00\x00\x00", f"{fn_spec['key']}: unlinked RELA slot non-zero at +{ro}")
            for k in range(4):
                mask.add(ro + k)
            disp = struct.unpack_from("<i", tgt, ro)[0]
            require(start + ro + 4 + disp == dst_va, f"{fn_spec['key']}: target VA mismatch at +{ro}")
            require(target.section_of(dst_va) == dst_sec, f"{fn_spec['key']}: section mismatch at +{ro}")
            if kind == "str":
                require(r.get("expected_utf8", "").encode("utf-8") == expected, "expected_utf8 mismatch")
                require(target.read_va(dst_va, len(expected)) == expected, "rodata literal mismatch")
            elif kind == "call":
                require(r.get("compiled_symbol") == expected and dst_va in target.fdes, "call target mismatch")
            elif kind == "got":
                require(target.dyn_rels.get(dst_va) == (8, extra, ""), "GOT relative mismatch")
            elif kind == "plt_import":
                got_va, sym_name = extra
                require(target.decode_plt_got(dst_va) == got_va, "PLT->GOT mismatch")
                require(target.dyn_rels.get(got_va) == (7, 0, sym_name), "PLT import mismatch")
        diffs = [i for i in range(length) if i not in mask and body[i] != tgt[i]]
        require(not diffs, f"{fn_spec['key']}: non-relocation byte diffs: {diffs[:8]}")
        ur.validate_unwind_record(rec["unwind"], start, target.uc_target)
        require(rec["unwind"]["result"] in ("equal", "padding"), f"{fn_spec['key']}: unwind not equal/padding")


def run_dual_rebuild(target):
    pass_a = build_once("A")
    pass_b = build_once("B")
    for fn in FUNCS:
        k = fn["key"]
        ba, ra, fa = pass_a[k]
        bb, rb, fb = pass_b[k]
        require(ba == bb, f"{k}: non-deterministic compiled bytes between pass A and pass B")
        require(ra == rb, f"{k}: non-deterministic relocations between pass A and pass B")
        require(uc.cause(fa, fb) == "equal" and ur.frame_digest(fa) == ur.frame_digest(fb),
                f"{k}: non-deterministic unwind frame between pass A and pass B")
    print("determinism: pass A == pass B (bytes, relocations, unwind identical)", flush=True)

    bodies = bytearray()
    fn_records = []
    for fn in FUNCS:
        body, relocs, frame = pass_a[fn["key"]]
        rec = verify_function(fn, body, relocs, frame, target)
        rec["bodies_offset"] = len(bodies)
        bodies.extend(body)
        fn_records.append(rec)
        print(
            f"match: {fn['key']} {hex(fn['start'])}..{hex(fn['end'])} "
            f"({fn['length']} B, {rec['non_relocation_bytes']} non-reloc, "
            f"{rec['relocation_count']} relocs, diffs=0, unwind={rec['unwind']['result']}:{rec['unwind']['record']})",
            flush=True,
        )

    doc = {
        "schema_version": 1,
        "issue": 3919,
        "component": "exchange",
        "target": "node115",
        "target_path": NODE_REL,
        "target_sha256": NODE_SHA256,
        "compiler": "rustc 1.95.0 (59807616e 2026-04-14)",
        "profile": {
            "opt_level": 3,
            "overflow_checks": True,
            "lto": "thin",
            "codegen_units": 16,
            "symbol_mangling_version": "v0",
        },
        "bodies_path": f"{PACKET_REL}/bodies.bin",
        "bodies_sha256": sha256_hex(bytes(bodies)),
        "total_bytes": len(bodies),
        "total_non_relocation_bytes": sum(r["non_relocation_bytes"] for r in fn_records),
        "total_relocation_bytes": sum(r["relocation_bytes"] for r in fn_records),
        "total_relocations": sum(r["relocation_count"] for r in fn_records),
        "functions": fn_records,
    }
    return bytes(bodies), doc


def run_self_test(bodies_bytes, doc, target):
    def expect_fail(label, mod_bodies, mod_doc):
        try:
            verify_committed_records(mod_bodies, mod_doc, target)
        except (ValueError, KeyError) as exc:
            print(f"self-test PASS ({label}): rejected with {exc}", flush=True)
            return
        raise AssertionError(f"self-test FAILED ({label}): corruption was accepted!")

    # 1. Flip one non-relocation byte in question (offset 0 is push rbp = 0x55)
    b1 = bytearray(bodies_bytes)
    b1[0] ^= 0x01
    d1 = copy.deepcopy(doc)
    d1["bodies_sha256"] = sha256_hex(bytes(b1))
    d1["functions"][0]["compiled_body_sha256"] = sha256_hex(bytes(b1[:1077]))
    expect_fail("flip-non-reloc-byte", bytes(b1), d1)

    # 2. Truncate bodies.bin by 1 byte
    b2 = bodies_bytes[:-1]
    d2 = copy.deepcopy(doc)
    d2["bodies_sha256"] = sha256_hex(b2)
    expect_fail("truncate-body", b2, d2)

    # 3. Drop one relocation entry
    d3 = copy.deepcopy(doc)
    d3["functions"][1]["relocations"].pop()
    expect_fail("drop-relocation", bodies_bytes, d3)

    # 4. Mutate one verified .rodata literal string
    d4 = copy.deepcopy(doc)
    for r in d4["functions"][0]["relocations"]:
        if r["check_kind"] == "str":
            r["expected_utf8"] = "mutated literal"
            break
    expect_fail("mutate-rodata-literal", bodies_bytes, d4)

    # 5. Patch non-zero bytes into an unlinked RELA slot (anti-target-patching guard)
    b5 = bytearray(bodies_bytes)
    ro = doc["functions"][0]["relocations"][0]["offset"]
    b5[ro] = 0x42
    d5 = copy.deepcopy(doc)
    d5["bodies_sha256"] = sha256_hex(bytes(b5))
    d5["functions"][0]["compiled_body_sha256"] = sha256_hex(bytes(b5[:1077]))
    expect_fail("nonzero-rela-slot", bytes(b5), d5)

    # 6. Corrupt unwind digest (flip result/digest consistency)
    d6 = copy.deepcopy(doc)
    d6["functions"][1]["unwind"]["record"] = "0000000000000000"
    d6["functions"][1]["unwind"]["result"] = "equal"
    expect_fail("corrupt-unwind-digest", bodies_bytes, d6)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="rebuild cleanly twice and write bodies.bin + records.json")
    ap.add_argument("--rebuild", action="store_true", help="run dual clean offline rebuild and compare to committed files")
    ap.add_argument("--check", action="store_true", help="verify committed bodies.bin and records.json against node #115")
    ap.add_argument("--self-test", action="store_true", help="run negative corruption controls")
    args = ap.parse_args()
    if not (args.write or args.rebuild or args.check or args.self_test):
        args.check = True

    target = TargetBinary(ROOT / NODE_REL)
    bodies_path = HERE / "bodies.bin"
    records_path = HERE / "records.json"

    if args.write:
        bodies_bytes, doc = run_dual_rebuild(target)
        bodies_path.write_bytes(bodies_bytes)
        records_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote: {bodies_path.name} ({len(bodies_bytes)} B), {records_path.name}", flush=True)
    elif args.rebuild:
        bodies_bytes, doc = run_dual_rebuild(target)
        require(bodies_path.read_bytes() == bodies_bytes, "rebuilt bodies.bin differs from committed bodies.bin")
        committed_doc = json.loads(records_path.read_text(encoding="utf-8"))
        require(committed_doc == doc, "rebuilt records.json differs from committed records.json")
        print("rebuild-check: PASS (rebuilt artifacts match committed files identically)", flush=True)

    if args.check:
        bodies_bytes = bodies_path.read_bytes()
        doc = json.loads(records_path.read_text(encoding="utf-8"))
        verify_committed_records(bodies_bytes, doc, target)
        unwind_summary = ",".join(f"{f['key']}={f['unwind']['result']}" for f in doc["functions"])
        print(
            f"check: PASS ({len(doc['functions'])} functions, {doc['total_bytes']} B, "
            f"{doc['total_non_relocation_bytes']} non-reloc B, 0 diffs, unwind={unwind_summary})",
            flush=True,
        )

    if args.self_test:
        bodies_bytes = bodies_path.read_bytes()
        doc = json.loads(records_path.read_text(encoding="utf-8"))
        run_self_test(bodies_bytes, doc, target)
        print("self-test: PASS (6/6 negative corruption controls rejected)", flush=True)


if __name__ == "__main__":
    main()
