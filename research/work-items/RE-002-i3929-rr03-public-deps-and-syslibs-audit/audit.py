"""Binary-grounded RR-03 audit of all 131 #115 z_vendor crates and 7 DT_NEEDED system libraries.

audit.py              verify stored audit.json against live #115 binary, vendor inventory, lockfiles, and registry
audit.py --write      regenerate audit.json from live inputs
audit.py --self-test  verify stored audit.json and run 6 negative corruption controls
"""
import bisect
from collections import Counter, defaultdict
import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry, require  # noqa: E402

NODE_PATH = ROOT / "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INV_PATH = ROOT / "research/work-items/RE-002-node115-vendor-inventory/inventory.json"
HL_LOCK = ROOT / "src/hl-node/Cargo.lock"
AUDIT_PATH = HERE / "audit.json"


def file_sha256(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def norm_crate(name: str) -> str:
    return re.sub(r"-\d+\.\d+.*$", "", name)


ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ELF64_EHDR_SIZE = 64
ELF64_PHDR_SIZE = 56
ELF64_SHDR_SIZE = 64
ELF64_DYN_SIZE = 16
ELF64_VERNEED_SIZE = 16
ELF64_VERNAUX_SIZE = 16
ELF64_VERDEF_SIZE = 20
ELF64_VERDAUX_SIZE = 8

PT_LOAD = 1
PT_DYNAMIC = 2

SHT_NULL = 0
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOBITS = 8
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERNEED = 0x6FFFFFFE

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_VERDEF = 0x6FFFFFFC
DT_VERDEFNUM = 0x6FFFFFFD
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF

VER_DEF_CURRENT = 1
VER_NEED_CURRENT = 1


def _validate_elf_path(path) -> Path:
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"invalid ELF path: {path!r}")
    raw = os.fspath(path)
    if type(raw) is not str or not raw:
        raise ValueError(f"invalid ELF path: {path!r}")
    return Path(raw)


def _read_exact(fh, offset: int, size: int, file_size: int, what: str) -> bytes:
    require(
        type(offset) is int
        and type(size) is int
        and type(file_size) is int
        and offset >= 0
        and size >= 0
        and file_size >= 0
        and offset + size <= file_size,
        f"{what} out of file bounds",
    )
    fh.seek(offset)
    data = fh.read(size)
    require(len(data) == size, f"short read for {what}")
    return data


def _read_cstr(strtab: bytes, offset: int, what: str) -> str:
    require(
        type(offset) is int and 0 <= offset < len(strtab),
        f"{what} string offset out of bounds: {offset}",
    )
    end = strtab.find(b"\x00", offset)
    require(end >= 0, f"unterminated string for {what} at offset {offset}")
    try:
        text = strtab[offset:end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 for {what} at offset {offset}") from exc
    require(len(text) > 0, f"empty string for {what} at offset {offset}")
    return text


def _claim_span(spans: list, start: int, size: int, limit: int, what: str) -> None:
    require(
        type(start) is int
        and type(size) is int
        and type(limit) is int
        and start >= 0
        and size > 0
        and limit >= 0
        and start + size <= limit,
        f"{what} out of bounds: {start}+{size} > {limit}",
    )
    end = start + size
    idx = bisect.bisect_left(spans, (start, end))
    if idx > 0 and spans[idx - 1][1] > start:
        raise ValueError(f"overlapping {what} at offset {start}")
    if idx < len(spans) and end > spans[idx][0]:
        raise ValueError(f"overlapping {what} at offset {start}")
    spans.insert(idx, (start, end))


def _parse_elf64_headers(fh, file_size: int):
    require(type(file_size) is int and file_size >= ELF64_EHDR_SIZE, "ELF file truncated before ELF64 header")
    ehdr = _read_exact(fh, 0, ELF64_EHDR_SIZE, file_size, "ELF64 header")
    (
        e_ident,
        _e_type,
        _e_machine,
        e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack("<16sHHIQQQIHHHHHH", ehdr)
    require(e_ident[:4] == ELF_MAGIC, "expected ELF magic")
    require(e_ident[4] == ELFCLASS64, "expected ELF64 input")
    require(e_ident[5] == ELFDATA2LSB, "expected little-endian ELF64 input")
    require(e_ident[6] == EV_CURRENT and e_version == EV_CURRENT, "unsupported ELF version")
    require(ELF64_EHDR_SIZE <= e_ehsize <= file_size, "invalid ELF64 header size")

    phdrs = []
    if e_phoff != 0 or e_phnum != 0:
        require(
            e_phoff >= e_ehsize and e_phentsize >= ELF64_PHDR_SIZE and e_phnum > 0,
            "invalid ELF64 program header table",
        )
        ph_raw = _read_exact(fh, e_phoff, e_phentsize * e_phnum, file_size, "program header table")
        for idx in range(e_phnum):
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                "<IIQQQQQQ", ph_raw, idx * e_phentsize
            )
            require(p_offset + p_filesz <= file_size, "program header outside file")
            require(p_vaddr + p_memsz <= (1 << 64), "program header span outside address space")
            if p_type in (PT_LOAD, PT_DYNAMIC):
                require(p_filesz <= p_memsz, "program header filesz exceeds memsz")
            phdrs.append(
                dict(
                    p_type=p_type,
                    p_flags=p_flags,
                    p_offset=p_offset,
                    p_vaddr=p_vaddr,
                    p_paddr=p_paddr,
                    p_filesz=p_filesz,
                    p_memsz=p_memsz,
                    p_align=p_align,
                )
            )

    shdrs = []
    if e_shoff != 0 or e_shnum != 0:
        require(e_shoff >= e_ehsize and e_shentsize >= ELF64_SHDR_SIZE, "invalid ELF64 section header table")
        shnum = e_shnum
        if shnum == 0:
            sh0 = _read_exact(fh, e_shoff, ELF64_SHDR_SIZE, file_size, "section header 0")
            shnum = struct.unpack_from("<Q", sh0, 32)[0]
            require(shnum > 0, "empty extended ELF64 section header table")
        sh_raw = _read_exact(fh, e_shoff, e_shentsize * shnum, file_size, "section header table")
        for idx in range(shnum):
            (
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                sh_info,
                sh_addralign,
                sh_entsize,
            ) = struct.unpack_from("<IIQQQQIIQQ", sh_raw, idx * e_shentsize)
            require(sh_addr + sh_size <= (1 << 64), "section span outside address space")
            if sh_type != SHT_NOBITS:
                require(sh_offset + sh_size <= file_size, "section outside file")
            shdrs.append(
                dict(
                    sh_name=sh_name,
                    sh_type=sh_type,
                    sh_flags=sh_flags,
                    sh_addr=sh_addr,
                    sh_offset=sh_offset,
                    sh_size=sh_size,
                    sh_link=sh_link,
                    sh_info=sh_info,
                    sh_addralign=sh_addralign,
                    sh_entsize=sh_entsize,
                )
            )
        require(shdrs[0]["sh_type"] == SHT_NULL, "section header 0 must be SHT_NULL")

    return e_ehsize, phdrs, shdrs


def _vaddr_to_file_range(phdrs, vaddr: int, min_size: int, file_size: int, what: str):
    require(type(vaddr) is int and vaddr >= 0, f"invalid virtual address for {what}")
    require(type(min_size) is int and min_size > 0, f"invalid size for {what}")
    require(type(file_size) is int and file_size >= 0, f"invalid file size for {what}")
    matches = [
        p
        for p in phdrs
        if p["p_type"] == PT_LOAD
        and p["p_filesz"] > 0
        and p["p_vaddr"] <= vaddr
        and vaddr + min_size <= p["p_vaddr"] + p["p_filesz"]
    ]
    require(len(matches) == 1, f"{what} virtual address {vaddr:#x} has no unique PT_LOAD mapping")
    seg = matches[0]
    offset = seg["p_offset"] + (vaddr - seg["p_vaddr"])
    avail = (seg["p_vaddr"] + seg["p_filesz"]) - vaddr
    require(offset + min_size <= file_size and offset + avail <= file_size, f"{what} outside file")
    return offset, avail


def _parse_dynamic_entries(dyn_bytes: bytes):
    require(
        len(dyn_bytes) >= ELF64_DYN_SIZE and len(dyn_bytes) % ELF64_DYN_SIZE == 0,
        "invalid .dynamic size",
    )
    needed_offsets = []
    singular = {}
    saw_null = False
    for off in range(0, len(dyn_bytes), ELF64_DYN_SIZE):
        d_tag, d_val = struct.unpack_from("<QQ", dyn_bytes, off)
        if d_tag == DT_NULL:
            saw_null = True
            break
        if d_tag == DT_NEEDED:
            needed_offsets.append(d_val)
        elif d_tag in (DT_STRTAB, DT_STRSZ, DT_VERNEED, DT_VERNEEDNUM, DT_VERDEF, DT_VERDEFNUM):
            require(d_tag not in singular, f"duplicate dynamic tag {d_tag:#x}")
            singular[d_tag] = d_val
    require(saw_null, ".dynamic section missing DT_NULL terminator")
    return needed_offsets, singular


def _parse_verneed_bytes(vn_bytes: bytes, strtab: bytes, expected_count: int):
    require(type(expected_count) is int and expected_count >= 0, "invalid VERNEED entry count")
    if expected_count == 0:
        require(len(vn_bytes) == 0, "non-empty SHT_GNU_verneed with zero entries")
        return {}
    require(len(vn_bytes) >= ELF64_VERNEED_SIZE, "truncated SHT_GNU_verneed section")
    verneed = {}
    spans = []
    vn_off = 0
    for idx in range(expected_count):
        _claim_span(spans, vn_off, ELF64_VERNEED_SIZE, len(vn_bytes), "Elf64_Verneed")
        vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from("<HHIII", vn_bytes, vn_off)
        require(vn_version == VER_NEED_CURRENT, f"unsupported Elf64_Verneed version: {vn_version}")
        filename = _read_cstr(strtab, vn_file, "verneed filename")
        require(filename not in verneed, f"duplicate verneed file entry: {filename}")
        tags = []
        if vn_cnt > 0:
            require(vn_aux > 0, f"missing vn_aux for {filename} with vn_cnt={vn_cnt}")
            aux_off = vn_off + vn_aux
            for aux_idx in range(vn_cnt):
                _claim_span(spans, aux_off, ELF64_VERNAUX_SIZE, len(vn_bytes), "Elf64_Vernaux")
                _vna_hash, _vna_flags, _vna_other, vna_name, vna_next = struct.unpack_from(
                    "<IHHII", vn_bytes, aux_off
                )
                tags.append(_read_cstr(strtab, vna_name, f"verneed tag for {filename}"))
                if aux_idx + 1 < vn_cnt:
                    require(vna_next > 0, f"truncated vernaux chain for {filename}")
                    aux_off += vna_next
                else:
                    require(vna_next == 0, f"unexpected trailing vernaux entry for {filename}")
        else:
            require(vn_aux == 0, f"unexpected vn_aux for {filename} with vn_cnt=0")
        verneed[filename] = tags
        if idx + 1 < expected_count:
            require(vn_next > 0, "truncated verneed chain")
            vn_off += vn_next
        else:
            require(vn_next == 0, "unexpected trailing verneed entry")
    return verneed


def _parse_verdef_bytes(vd_bytes: bytes, strtab: bytes, expected_count: int):
    require(type(expected_count) is int and expected_count >= 0, "invalid VERDEF entry count")
    if expected_count == 0:
        require(len(vd_bytes) == 0, "non-empty SHT_GNU_verdef with zero entries")
        return set()
    require(len(vd_bytes) >= ELF64_VERDEF_SIZE, "truncated SHT_GNU_verdef section")
    names = set()
    spans = []
    vd_off = 0
    for idx in range(expected_count):
        _claim_span(spans, vd_off, ELF64_VERDEF_SIZE, len(vd_bytes), "Elf64_Verdef")
        vd_version, _vd_flags, _vd_ndx, vd_cnt, _vd_hash, vd_aux, vd_next = struct.unpack_from(
            "<HHHHIII", vd_bytes, vd_off
        )
        require(vd_version == VER_DEF_CURRENT, f"unsupported Elf64_Verdef version: {vd_version}")
        require(vd_cnt >= 1 and vd_aux > 0, "invalid Elf64_Verdef aux metadata")
        aux_off = vd_off + vd_aux
        for aux_idx in range(vd_cnt):
            _claim_span(spans, aux_off, ELF64_VERDAUX_SIZE, len(vd_bytes), "Elf64_Verdaux")
            vda_name, vda_next = struct.unpack_from("<II", vd_bytes, aux_off)
            tag = _read_cstr(strtab, vda_name, "verdef tag")
            if aux_idx == 0:
                names.add(tag)
            if aux_idx + 1 < vd_cnt:
                require(vda_next > 0, "truncated verdaux chain")
                aux_off += vda_next
            else:
                require(vda_next == 0, "unexpected trailing verdaux entry")
        if idx + 1 < expected_count:
            require(vd_next > 0, "truncated verdef chain")
            vd_off += vd_next
        else:
            require(vd_next == 0, "unexpected trailing verdef entry")
    return names


def _parse_elf64_dynamic_and_versions_python(path: Path):
    path = _validate_elf_path(path)
    with path.open("rb") as fh:
        file_size = os.fstat(fh.fileno()).st_size
        e_ehsize, phdrs, shdrs = _parse_elf64_headers(fh, file_size)

        if shdrs:
            dyn_secs = [s for s in shdrs if s["sh_type"] == SHT_DYNAMIC]
            require(len(dyn_secs) == 1, f"expected 1 SHT_DYNAMIC section, found {len(dyn_secs)}")
            dyn_sec = dyn_secs[0]
            require(dyn_sec["sh_offset"] >= e_ehsize, "SHT_DYNAMIC overlaps ELF64 header")
            require(dyn_sec["sh_entsize"] == ELF64_DYN_SIZE, "invalid SHT_DYNAMIC sh_entsize")

            pt_dyns = [p for p in phdrs if p["p_type"] == PT_DYNAMIC]
            if pt_dyns:
                require(len(pt_dyns) == 1, f"expected 1 PT_DYNAMIC segment, found {len(pt_dyns)}")
                pt_dyn = pt_dyns[0]
                require(
                    pt_dyn["p_offset"] == dyn_sec["sh_offset"]
                    and pt_dyn["p_vaddr"] == dyn_sec["sh_addr"]
                    and pt_dyn["p_filesz"] == dyn_sec["sh_size"],
                    "PT_DYNAMIC does not match SHT_DYNAMIC",
                )

            str_idx = dyn_sec["sh_link"]
            require(0 < str_idx < len(shdrs), f"invalid SHT_DYNAMIC sh_link: {str_idx}")
            dynstr_sec = shdrs[str_idx]
            require(dynstr_sec["sh_type"] == SHT_STRTAB, "SHT_DYNAMIC sh_link is not SHT_STRTAB")
            require(dynstr_sec["sh_offset"] >= e_ehsize, "linked SHT_STRTAB overlaps ELF64 header")
            dynstr_bytes = _read_exact(
                fh, dynstr_sec["sh_offset"], dynstr_sec["sh_size"], file_size, ".dynstr"
            )

            dyn_bytes = _read_exact(
                fh, dyn_sec["sh_offset"], dyn_sec["sh_size"], file_size, ".dynamic"
            )
            needed_offsets, singular = _parse_dynamic_entries(dyn_bytes)
            if DT_STRTAB in singular:
                require(
                    singular[DT_STRTAB] == dynstr_sec["sh_addr"],
                    "DT_STRTAB does not match linked SHT_STRTAB address",
                )
            if DT_STRSZ in singular:
                require(
                    0 < singular[DT_STRSZ] <= len(dynstr_bytes),
                    "DT_STRSZ out of bounds for linked SHT_STRTAB",
                )
                dynstr_view = dynstr_bytes[: singular[DT_STRSZ]]
            else:
                dynstr_view = dynstr_bytes

            needed = [_read_cstr(dynstr_view, off, "DT_NEEDED") for off in needed_offsets]

            vn_secs = [s for s in shdrs if s["sh_type"] == SHT_GNU_VERNEED]
            require(len(vn_secs) <= 1, f"expected at most 1 SHT_GNU_verneed section, found {len(vn_secs)}")
            has_dt_vn = DT_VERNEED in singular or DT_VERNEEDNUM in singular
            if has_dt_vn:
                require(
                    DT_VERNEED in singular and DT_VERNEEDNUM in singular,
                    "incomplete DT_VERNEED/DT_VERNEEDNUM pair",
                )
            if vn_secs:
                vn_sec = vn_secs[0]
                require(vn_sec["sh_offset"] >= e_ehsize, "SHT_GNU_verneed overlaps ELF64 header")
                if has_dt_vn:
                    require(
                        singular[DT_VERNEED] == vn_sec["sh_addr"],
                        "DT_VERNEED does not match SHT_GNU_verneed address",
                    )
                    require(
                        singular[DT_VERNEEDNUM] == vn_sec["sh_info"],
                        "DT_VERNEEDNUM does not match SHT_GNU_verneed sh_info",
                    )
                vn_str_idx = vn_sec["sh_link"]
                require(0 < vn_str_idx < len(shdrs), f"invalid SHT_GNU_verneed sh_link: {vn_str_idx}")
                vn_str_sec = shdrs[vn_str_idx]
                require(vn_str_sec["sh_type"] == SHT_STRTAB, "SHT_GNU_verneed sh_link is not SHT_STRTAB")
                require(vn_str_sec["sh_offset"] >= e_ehsize, "verneed SHT_STRTAB overlaps ELF64 header")
                vn_str_bytes = (
                    dynstr_view
                    if vn_str_idx == str_idx
                    else _read_exact(fh, vn_str_sec["sh_offset"], vn_str_sec["sh_size"], file_size, "verneed strtab")
                )
                vn_bytes = _read_exact(
                    fh, vn_sec["sh_offset"], vn_sec["sh_size"], file_size, ".gnu.version_r"
                )
                verneed = _parse_verneed_bytes(vn_bytes, vn_str_bytes, vn_sec["sh_info"])
            else:
                require(
                    not has_dt_vn or singular[DT_VERNEEDNUM] == 0,
                    "DT_VERNEED present without SHT_GNU_verneed section",
                )
                verneed = {}

            vd_secs = [s for s in shdrs if s["sh_type"] == SHT_GNU_VERDEF]
            require(len(vd_secs) <= 1, f"expected at most 1 SHT_GNU_verdef section, found {len(vd_secs)}")
            has_dt_vd = DT_VERDEF in singular or DT_VERDEFNUM in singular
            if has_dt_vd:
                require(
                    DT_VERDEF in singular and DT_VERDEFNUM in singular,
                    "incomplete DT_VERDEF/DT_VERDEFNUM pair",
                )
            if vd_secs:
                vd_sec = vd_secs[0]
                require(vd_sec["sh_offset"] >= e_ehsize, "SHT_GNU_verdef overlaps ELF64 header")
                if has_dt_vd:
                    require(
                        singular[DT_VERDEF] == vd_sec["sh_addr"],
                        "DT_VERDEF does not match SHT_GNU_verdef address",
                    )
                    require(
                        singular[DT_VERDEFNUM] == vd_sec["sh_info"],
                        "DT_VERDEFNUM does not match SHT_GNU_verdef sh_info",
                    )
                vd_str_idx = vd_sec["sh_link"]
                require(0 < vd_str_idx < len(shdrs), f"invalid SHT_GNU_verdef sh_link: {vd_str_idx}")
                vd_str_sec = shdrs[vd_str_idx]
                require(vd_str_sec["sh_type"] == SHT_STRTAB, "SHT_GNU_verdef sh_link is not SHT_STRTAB")
                require(vd_str_sec["sh_offset"] >= e_ehsize, "verdef SHT_STRTAB overlaps ELF64 header")
                vd_str_bytes = (
                    dynstr_view
                    if vd_str_idx == str_idx
                    else _read_exact(fh, vd_str_sec["sh_offset"], vd_str_sec["sh_size"], file_size, "verdef strtab")
                )
                vd_bytes = _read_exact(
                    fh, vd_sec["sh_offset"], vd_sec["sh_size"], file_size, ".gnu.version_d"
                )
                verdef = _parse_verdef_bytes(vd_bytes, vd_str_bytes, vd_sec["sh_info"])
            else:
                require(
                    not has_dt_vd or singular[DT_VERDEFNUM] == 0,
                    "DT_VERDEF present without SHT_GNU_verdef section",
                )
                verdef = set()

            return needed, verneed, verdef, True

        # Section-stripped ELF64 fallback via PT_DYNAMIC + PT_LOAD.
        pt_dyns = [p for p in phdrs if p["p_type"] == PT_DYNAMIC]
        require(len(pt_dyns) == 1, f"expected 1 PT_DYNAMIC segment, found {len(pt_dyns)}")
        pt_dyn = pt_dyns[0]
        require(pt_dyn["p_offset"] >= e_ehsize, "PT_DYNAMIC overlaps ELF64 header")
        dyn_bytes = _read_exact(fh, pt_dyn["p_offset"], pt_dyn["p_filesz"], file_size, "PT_DYNAMIC")
        needed_offsets, singular = _parse_dynamic_entries(dyn_bytes)
        require(DT_STRTAB in singular and DT_STRSZ in singular, "PT_DYNAMIC requires DT_STRTAB and DT_STRSZ")
        require(singular[DT_STRSZ] > 0, "DT_STRSZ must be positive")
        str_off, _ = _vaddr_to_file_range(phdrs, singular[DT_STRTAB], singular[DT_STRSZ], file_size, "DT_STRTAB")
        require(str_off >= e_ehsize, "DT_STRTAB overlaps ELF64 header")
        dynstr_bytes = _read_exact(fh, str_off, singular[DT_STRSZ], file_size, "DT_STRTAB")
        needed = [_read_cstr(dynstr_bytes, off, "DT_NEEDED") for off in needed_offsets]

        if DT_VERNEED in singular or DT_VERNEEDNUM in singular:
            require(
                DT_VERNEED in singular and DT_VERNEEDNUM in singular,
                "incomplete DT_VERNEED/DT_VERNEEDNUM pair",
            )
            if singular[DT_VERNEEDNUM] == 0:
                verneed = {}
            else:
                vn_off, vn_avail = _vaddr_to_file_range(
                    phdrs, singular[DT_VERNEED], ELF64_VERNEED_SIZE, file_size, "DT_VERNEED"
                )
                require(vn_off >= e_ehsize, "DT_VERNEED overlaps ELF64 header")
                vn_bytes = _read_exact(fh, vn_off, vn_avail, file_size, "DT_VERNEED")
                verneed = _parse_verneed_bytes(vn_bytes, dynstr_bytes, singular[DT_VERNEEDNUM])
        else:
            verneed = {}

        if DT_VERDEF in singular or DT_VERDEFNUM in singular:
            require(
                DT_VERDEF in singular and DT_VERDEFNUM in singular,
                "incomplete DT_VERDEF/DT_VERDEFNUM pair",
            )
            if singular[DT_VERDEFNUM] == 0:
                verdef = set()
            else:
                vd_off, vd_avail = _vaddr_to_file_range(
                    phdrs, singular[DT_VERDEF], ELF64_VERDEF_SIZE, file_size, "DT_VERDEF"
                )
                require(vd_off >= e_ehsize, "DT_VERDEF overlaps ELF64 header")
                vd_bytes = _read_exact(fh, vd_off, vd_avail, file_size, "DT_VERDEF")
                verdef = _parse_verdef_bytes(vd_bytes, dynstr_bytes, singular[DT_VERDEFNUM])
        else:
            verdef = set()

        return needed, verneed, verdef, False


class _ReadelfUnavailable(Exception):
    """Raised when external readelf cannot run or emits non-GNU/errored output."""


def parse_elf_dynamic_python(path: Path):
    needed, verneed, _verdef, _has_sections = _parse_elf64_dynamic_and_versions_python(path)
    return needed, verneed


def _parse_readelf_dynamic_output(out: str):
    saw_dynamic = False
    section = None
    needed = []
    cur = None
    verneed = {}
    for line in out.splitlines():
        if line.startswith("Dynamic section at offset "):
            saw_dynamic = True
            section = "dynamic"
            cur = None
            continue
        if line.startswith("Version needs section "):
            section = "verneed"
            cur = None
            continue
        if line.startswith(("Version symbols section ", "Version definition section ")):
            section = "other"
            cur = None
            continue
        if section == "dynamic":
            m_need = re.search(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", line)
            if m_need:
                needed.append(m_need.group(1))
        elif section == "verneed":
            m = re.search(r"File:\s+(\S+)", line)
            if m:
                cur = m.group(1)
                verneed.setdefault(cur, [])
            m2 = re.search(r"Name:\s+(\S+)\s+Flags:", line)
            if m2 and cur:
                verneed[cur].append(m2.group(1))
    if not saw_dynamic:
        raise _ReadelfUnavailable("readelf output missing Dynamic section")
    return needed, verneed


def parse_elf_dynamic_readelf(path: Path, readelf_bin: str = "readelf"):
    path = _validate_elf_path(path)
    try:
        proc = subprocess.run(
            [readelf_bin, "-d", "-V", "--", str(path)],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            check=False,
        )
    except (OSError, UnicodeDecodeError) as exc:
        raise _ReadelfUnavailable(f"readelf invocation failed for {path}: {exc}") from exc
    if proc.returncode != 0 or proc.stderr.strip():
        detail = proc.stderr.strip() or f"exit status {proc.returncode}"
        raise _ReadelfUnavailable(f"readelf failed for {path}: {detail}")
    return _parse_readelf_dynamic_output(proc.stdout)


def parse_elf_dynamic(path: Path):
    path = _validate_elf_path(path)
    py_needed, py_verneed, _py_verdef, has_sections = _parse_elf64_dynamic_and_versions_python(path)
    readelf_bin = shutil.which("readelf")
    if readelf_bin is not None and has_sections:
        try:
            re_needed, re_verneed = parse_elf_dynamic_readelf(path, readelf_bin=readelf_bin)
        except _ReadelfUnavailable:
            return py_needed, py_verneed
        require(
            re_needed == py_needed and re_verneed == py_verneed,
            f"readelf and pure-Python ELF64 dynamic metadata disagree for {path}",
        )
    return py_needed, py_verneed


def parse_elf_defined_versions_python(path: Path):
    _needed, _verneed, verdef, _has_sections = _parse_elf64_dynamic_and_versions_python(path)
    return verdef


def parse_elf_defined_versions_readelf(path: Path, readelf_bin: str = "readelf"):
    path = _validate_elf_path(path)
    try:
        proc = subprocess.run(
            [readelf_bin, "-V", "--", str(path)],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            check=False,
        )
    except (OSError, UnicodeDecodeError) as exc:
        raise _ReadelfUnavailable(f"readelf -V invocation failed for {path}: {exc}") from exc
    if proc.returncode != 0 or proc.stderr.strip():
        detail = proc.stderr.strip() or f"exit status {proc.returncode}"
        raise _ReadelfUnavailable(f"readelf -V failed for {path}: {detail}")
    saw_gnu_v = False
    in_verdef = False
    have = set()
    for line in proc.stdout.splitlines():
        if line == "No version information found in this file.":
            saw_gnu_v = True
            in_verdef = False
            continue
        if line.startswith("Version definition section "):
            saw_gnu_v = True
            in_verdef = True
            continue
        if line.startswith(("Version symbols section ", "Version needs section ")):
            saw_gnu_v = True
            in_verdef = False
            continue
        if in_verdef:
            m = re.search(r"Name:\s+(\S+)", line)
            if m:
                have.add(m.group(1))
    if not saw_gnu_v:
        raise _ReadelfUnavailable("readelf -V output missing GNU version header")
    return have


def parse_elf_defined_versions(path: Path):
    path = _validate_elf_path(path)
    _py_needed, _py_verneed, py_verdef, has_sections = _parse_elf64_dynamic_and_versions_python(path)
    readelf_bin = shutil.which("readelf")
    if readelf_bin is not None and has_sections:
        try:
            re_verdef = parse_elf_defined_versions_readelf(path, readelf_bin=readelf_bin)
        except _ReadelfUnavailable:
            return py_verdef
        require(
            re_verdef == py_verdef,
            f"readelf -V and pure-Python ELF64 verdef metadata disagree for {path}",
        )
    return py_verdef


def collect_src_vendors():
    by_name = defaultdict(list)
    for ct in sorted((ROOT / "src").glob("*/vendor/*/Cargo.toml")):
        txt = ct.read_text(errors="ignore")
        m_name = re.search(r'^name\s*=\s*"([^"]+)"', txt, re.M)
        m_ver = re.search(r'^version\s*=\s*"([^"]+)"', txt, re.M)
        m_lic = re.search(r'^license(?:-file)?\s*=\s*"([^"]+)"', txt, re.M)
        if not m_name:
            continue
        by_name[m_name.group(1)].append(
            dict(
                version=m_ver.group(1) if m_ver else None,
                license=m_lic.group(1) if m_lic else None,
                path=ct.parent.relative_to(ROOT).as_posix(),
            )
        )
    return by_name


def parse_lock_packages(lock_path: Path):
    txt = lock_path.read_text()
    pkgs = {}
    external = []
    for block in txt.split("[[package]]")[1:]:
        m_n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        m_v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        m_s = re.search(r'^source\s*=\s*"([^"]+)"', block, re.M)
        if not m_n:
            continue
        name = m_n.group(1)
        ver = m_v.group(1) if m_v else None
        src = m_s.group(1) if m_s else None
        pkgs.setdefault(name, []).append(ver)
        if src:
            external.append(dict(name=name, version=ver, source=src))
    return pkgs, external


def build_audit():
    require(file_sha256(NODE_PATH) == NODE_SHA256, "target #115 digest mismatch")
    inv = json.loads(INV_PATH.read_text())
    hl_pkgs, hl_external = parse_lock_packages(HL_LOCK)
    src_vendors = collect_src_vendors()

    src_lock_count = 0
    src_lock_external = []
    for lp in sorted((ROOT / "src").glob("*/Cargo.lock")):
        src_lock_count += 1
        _, exts = parse_lock_packages(lp)
        if exts:
            src_lock_external.append(dict(lock=lp.relative_to(ROOT).as_posix(), external=exts))

    reg = load_registry(ROOT)
    dep_totals = defaultdict(lambda: [0, 0])
    label_hits = defaultdict(lambda: [0, 0])
    z_list = inv["vendored"]
    z_bases = {norm_crate(e["directory"]) for e in z_list}
    for w in reg["windows"]:
        sz = w["end"] - w["start"]
        dep = w.get("dependency") or "first-party"
        dep_totals[dep][0] += 1
        dep_totals[dep][1] += sz
        if dep in ("vendored-crates", "native-libraries", "zstandard", "socket2"):
            lbl = w.get("label", "").lower()
            for base in z_bases:
                b_us = base.replace("-", "_")
                if (
                    lbl.startswith(base)
                    or lbl.startswith(b_us)
                    or f" {base}" in lbl
                    or f" {b_us}" in lbl
                    or f"{b_us}::" in lbl
                ):
                    label_hits[base][0] += 1
                    label_hits[base][1] += sz
                    break

    crate_records = []
    counts = Counter()
    for entry in sorted(z_list, key=lambda e: e["directory"]):
        dname = entry["directory"]
        base = norm_crate(dname)
        alt = base.replace("-", "_")
        in_hl = sorted(set(hl_pkgs.get(base, []) + hl_pkgs.get(alt, [])))
        vend_entries = src_vendors.get(base, []) + (src_vendors.get(alt, []) if alt != base else [])
        vend_vers = sorted({v["version"] for v in vend_entries if v["version"]})
        vend_lics = sorted({v["license"] for v in vend_entries if v["license"]})
        if in_hl:
            status = "in_hl_node_lock"
        elif vend_entries:
            status = "vendored_in_src_only"
        else:
            status = "open_not_in_src"
        counts[status] += 1
        matched_w, matched_b = label_hits.get(base, [0, 0])
        crate_records.append(
            dict(
                directory=dname,
                crate=base,
                version_in_path=entry.get("version_in_path"),
                source_file_count=len(entry.get("source_files", [])),
                status=status,
                hl_node_versions=in_hl,
                src_vendor_versions=vend_vers,
                observed_licenses=vend_lics,
                matched_text_windows_approx=matched_w,
                matched_text_bytes_approx=matched_b,
            )
        )

    needed_115, verneed_115 = parse_elf_dynamic(NODE_PATH)
    syslib_records = []
    for lib in needed_115:
        req_vers = verneed_115.get(lib, [])
        sys_path = Path("/lib/x86_64-linux-gnu") / lib
        if not sys_path.exists():
            sys_path = Path("/lib64") / lib
        host_ok = False
        missing_vers = req_vers
        if sys_path.exists():
            have = parse_elf_defined_versions(sys_path)
            missing_vers = [v for v in req_vers if v not in have]
            host_ok = len(missing_vers) == 0
        syslib_records.append(
            dict(
                soname=lib,
                verneed_count=len(req_vers),
                verneed_tags=req_vers,
                ubuntu2404_runtime_present=sys_path.exists(),
                ubuntu2404_verneed_satisfied=host_ok,
                ubuntu2404_verneed_missing=missing_vers,
                in_current_hl_node_dt_needed=lib in ("libgcc_s.so.1", "libc.so.6", "ld-linux-x86-64.so.2"),
            )
        )

    return dict(
        schema_version=1,
        target_sha256=NODE_SHA256,
        inventory_sha256=file_sha256(INV_PATH),
        hl_node_lock_sha256=file_sha256(HL_LOCK),
        rr03_status="open",
        summary=dict(
            z_vendor_total=len(crate_records),
            in_hl_node_lock=counts["in_hl_node_lock"],
            vendored_in_src_only=counts["vendored_in_src_only"],
            open_not_in_src=counts["open_not_in_src"],
            hl_node_lock_packages=sum(len(v) for v in hl_pkgs.values()),
            hl_node_lock_external_sources=len(hl_external),
            top_level_src_locks_audited=src_lock_count,
            top_level_src_locks_with_external_sources=len(src_lock_external),
            dt_needed_target_total=len(needed_115),
            dt_needed_in_current_hl_node=sum(1 for r in syslib_records if r["in_current_hl_node_dt_needed"]),
            dt_needed_missing_from_hl_node=sum(1 for r in syslib_records if not r["in_current_hl_node_dt_needed"]),
            verneed_target_total=sum(r["verneed_count"] for r in syslib_records),
            verneed_satisfied_on_ubuntu2404=sum(
                r["verneed_count"] - len(r["ubuntu2404_verneed_missing"]) for r in syslib_records
            ),
            dependency_text_coverage={
                k: dict(windows=v[0], bytes=v[1]) for k, v in sorted(dep_totals.items())
            },
        ),
        dt_needed=syslib_records,
        z_vendor_crates=crate_records,
    )


def verify(doc):
    require(doc["target_sha256"] == NODE_SHA256, "target digest")
    require(file_sha256(NODE_PATH) == NODE_SHA256, "live target #115 digest")
    require(doc["inventory_sha256"] == file_sha256(INV_PATH), "inventory digest")
    require(doc["rr03_status"] == "open", "RR-03 must remain honestly open while z_vendor/DT_NEEDED gaps remain")
    s = doc["summary"]
    require(s["z_vendor_total"] == 131, "131 target z_vendor crates")
    require(
        s["in_hl_node_lock"] + s["vendored_in_src_only"] + s["open_not_in_src"] == s["z_vendor_total"],
        "z_vendor partition sum",
    )
    require(len(doc["z_vendor_crates"]) == 131, "z_vendor record count")
    require(s["hl_node_lock_external_sources"] == 0, "hl-node lock external sources")
    require(s["top_level_src_locks_with_external_sources"] == 0, "src locks external sources")
    require(s["dt_needed_target_total"] == 7 and len(doc["dt_needed"]) == 7, "7 DT_NEEDED libs")
    require(s["verneed_target_total"] == 53, "53 VERNEED entries")
    require(s["verneed_satisfied_on_ubuntu2404"] == 53, "53/53 VERNEED satisfied")
    needed_live, verneed_live = parse_elf_dynamic(NODE_PATH)
    require([r["soname"] for r in doc["dt_needed"]] == needed_live, "live DT_NEEDED match")
    for r in doc["dt_needed"]:
        require(r["verneed_tags"] == verneed_live.get(r["soname"], []), "live VERNEED match for " + r["soname"])
    return s


def self_test(doc):
    verify(doc)
    controls = 0
    for mut in (
        lambda d: d.__setitem__("rr03_status", "approved"),
        lambda d: d.__setitem__("target_sha256", "0" * 64),
        lambda d: d["z_vendor_crates"].pop(),
        lambda d: d["summary"].__setitem__("hl_node_lock_external_sources", 1),
        lambda d: d["dt_needed"].pop(),
        lambda d: d["dt_needed"][0]["verneed_tags"].__setitem__(0, "GLIBCXX_9.9.9"),
    ):
        bad = copy.deepcopy(doc)
        mut(bad)
        try:
            verify(bad)
        except ValueError:
            controls += 1
        else:
            raise AssertionError("negative control was not rejected")
    return controls


def main(argv):
    if "--write" in argv:
        doc = build_audit()
        AUDIT_PATH.write_text(json.dumps(doc, indent=2) + "\n")
        print("wrote", AUDIT_PATH)
    doc = json.loads(AUDIT_PATH.read_text())
    s = verify(doc)
    if "--self-test" in argv:
        c = self_test(doc)
        print(f"self-test passed: {c}/6 negative controls rejected")
    print("verified summary:", json.dumps(s, indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])
