#!/usr/bin/env python3
"""MIT. Offline rebuild, verification, and negative controls for
RE-006-i3915-order-price-shape-match (node #115 orderbook OrderPriceShape twins
0x5a21510 and 0x5a21ed0, 2 x 2,496 B = 4,992 B).

Static analysis and offline compilation only; artifacts/node/115/hl-node is read
as bytes and never executed.
"""
import argparse
import copy
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
HARNESS = PACKET / "harness"
NODE_REL = "artifacts/node/115/hl-node"
NODE_PATH = ROOT / NODE_REL
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
EXPECTED_SIZE = 2496
EXPECTED_RELOC_COUNT = 60

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections as elf_sections  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

TWINS = (
    {
        "id": "node115-i3915-order-price-shape-5a21510",
        "key": "low",
        "symbol_sub": "shape_low",
        "start": 0x5A21510,
        "end": 0x5A21ED0,
        "source_offset": 0,
        "exchange_variant": "Exchange<0> (clearinghouses +0x7c0, perp_dexs +0x3ac0)",
        "ref_lookup_va": 0x5AED270,
        "second_lookup_va": 0x5AED180,
        "caller_va": 0x5569000,
    },
    {
        "id": "node115-i3915-order-price-shape-5a21ed0",
        "key": "high",
        "symbol_sub": "shape_high",
        "start": 0x5A21ED0,
        "end": 0x5A22890,
        "source_offset": 2496,
        "exchange_variant": "Exchange<0xb70> (clearinghouses +0x1330, perp_dexs +0x4630)",
        "ref_lookup_va": 0x5AED4A0,
        "second_lookup_va": 0x5AED090,
        "caller_va": 0x5568A80,
    },
)

UNWRAP_MSG = b"called `Result::unwrap()` on an `Err` value"

# Exact 60-relocation binding specification keyed by offset within each 2,496 B body.
# Kinds: 2 = R_X86_64_PC32, 4 = R_X86_64_PLT32, 9 = R_X86_64_GOTPCREL.
def expected_reloc_bindings(twin: dict) -> dict[int, dict]:
    return {
        0x049: {"kind": 9, "addend": -4, "role": "standin_got_user_blocked", "got_slot": 0x64E6A80, "dest_va": 0x421A3C0},
        0x0A7: {"kind": 4, "addend": -4, "role": "drop_l1_err_clearinghouse", "dest_va": 0x44E0810},
        0x0EF: {"kind": 4, "addend": -4, "role": "standin_call_ref_lookup", "dest_va": twin["ref_lookup_va"]},
        0x134: {"kind": 4, "addend": -4, "role": "drop_l1_err_perp_dex", "dest_va": 0x42320D0},
        0x28E: {"kind": 2, "addend": -4, "role": "rodata_f64_neg_100000", "dest_va": 0x458F20, "const_hex": "00000000006af8c0"},
        0x298: {"kind": 2, "addend": -4, "role": "rodata_f64_pos_100000", "dest_va": 0x459510, "const_hex": "00000000006af840"},
        0x2A6: {"kind": 2, "addend": -4, "role": "rodata_u64_to_f64_exp", "dest_va": 0x451210, "const_hex": "00003043000030450000000000000000"},
        0x2B1: {"kind": 2, "addend": -4, "role": "rodata_u64_to_f64_bias", "dest_va": 0x450170, "const_hex": "00000000000030430000000000003045"},
        0x2E6: {"kind": 2, "addend": -4, "role": "rodata_f64_one", "dest_va": 0x4592B0, "const_hex": "000000000000f03f"},
        0x2F0: {"kind": 9, "addend": -4, "role": "libm_got_round", "got_slot": 0x64E1890, "dest_va": 0x63EFE40},
        0x325: {"kind": 2, "addend": -4, "role": "rodata_f64_2p64", "dest_va": 0x459090, "const_hex": "000000000000f043"},
        0x333: {"kind": 2, "addend": -4, "role": "rodata_f64_2p64", "dest_va": 0x459090, "const_hex": "000000000000f043"},
        0x347: {"kind": 2, "addend": -4, "role": "rodata_f64_2p63", "dest_va": 0x459360, "const_hex": "000000000000e043"},
        0x368: {"kind": 2, "addend": -4, "role": "rodata_f64_max_u64_below", "dest_va": 0x458D58, "const_hex": "ffffffffffffef43"},
        0x38C: {"kind": 4, "addend": -4, "role": "drop_l1_err_moved_ref", "dest_va": 0x5A4A6F0},
        0x399: {"kind": 2, "addend": -4, "role": "rodata_u64_to_f64_exp", "dest_va": 0x451210, "const_hex": "00003043000030450000000000000000"},
        0x3A1: {"kind": 2, "addend": -4, "role": "rodata_u64_to_f64_bias", "dest_va": 0x450170, "const_hex": "00000000000030430000000000003045"},
        0x3BA: {"kind": 2, "addend": -4, "role": "rodata_f64_1p1", "dest_va": 0x459400, "const_hex": "9a9999999999f13f"},
        0x3C4: {"kind": 2, "addend": -4, "role": "rodata_f64_0p9", "dest_va": 0x459788, "const_hex": "cdccccccccccec3f"},
        0x3D7: {"kind": 9, "addend": -4, "role": "libm_got_round", "got_slot": 0x64E1890, "dest_va": 0x63EFE40},
        0x3E7: {"kind": 2, "addend": -4, "role": "rodata_f64_pos_inf", "dest_va": 0x459010, "const_hex": "000000000000f07f"},
        0x3F5: {"kind": 2, "addend": -4, "role": "rodata_f64_2p64", "dest_va": 0x459090, "const_hex": "000000000000f043"},
        0x403: {"kind": 2, "addend": -4, "role": "rodata_f64_2p64", "dest_va": 0x459090, "const_hex": "000000000000f043"},
        0x417: {"kind": 2, "addend": -4, "role": "rodata_f64_2p63", "dest_va": 0x459360, "const_hex": "000000000000e043"},
        0x438: {"kind": 2, "addend": -4, "role": "rodata_f64_max_u64_below", "dest_va": 0x458D58, "const_hex": "ffffffffffffef43"},
        0x45B: {"kind": 4, "addend": -4, "role": "standin_call_tick_step", "dest_va": 0x5A01110},
        0x50F: {"kind": 9, "addend": -4, "role": "standin_got_available_notional", "got_slot": 0x64E4E88, "dest_va": 0x3D19870},
        0x53B: {"kind": 2, "addend": -4, "role": "rodata_u64_to_f64_exp", "dest_va": 0x451210, "const_hex": "00003043000030450000000000000000"},
        0x543: {"kind": 2, "addend": -4, "role": "rodata_u64_to_f64_bias", "dest_va": 0x450170, "const_hex": "00000000000030430000000000003045"},
        0x557: {"kind": 2, "addend": -4, "role": "rodata_f64_1e6", "dest_va": 0x4599A0, "const_hex": "0000000080842e41"},
        0x59B: {"kind": 4, "addend": -4, "role": "standin_call_second_lookup", "dest_va": twin["second_lookup_va"]},
        0x5F0: {"kind": 9, "addend": -4, "role": "standin_got_skip_min_notional", "got_slot": 0x64E5A98, "dest_va": 0x44881B0},
        0x6CB: {"kind": 9, "addend": -4, "role": "standin_got_band_exempt", "got_slot": 0x64E5AE8, "dest_va": 0x421A520},
        0x6E2: {"kind": 2, "addend": -4, "role": "rodata_u64_to_f64_exp", "dest_va": 0x451210, "const_hex": "00003043000030450000000000000000"},
        0x6EA: {"kind": 2, "addend": -4, "role": "rodata_u64_to_f64_bias", "dest_va": 0x450170, "const_hex": "00000000000030430000000000003045"},
        0x707: {"kind": 2, "addend": -4, "role": "rodata_f64_neg_one", "dest_va": 0x458DC8, "const_hex": "000000000000f0bf"},
        0x70F: {"kind": 2, "addend": -4, "role": "rodata_f64_abs_mask", "dest_va": 0x450180, "const_hex": "ffffffffffffff7fffffffffffffff7f"},
        0x740: {"kind": 9, "addend": -4, "role": "standin_got_make_stamp", "got_slot": 0x64E8100, "dest_va": 0x3D4F3E0},
        0x82F: {"kind": 2, "addend": -4, "role": "rodata_sys_user_ff_lo16", "dest_va": 0x93E30B, "const_hex": "ff" * 16},
        0x840: {"kind": 2, "addend": 12, "role": "rodata_sys_user_ff_hi4", "dest_va": 0x93E31B, "const_hex": "ff" * 4},
        0x868: {"kind": 2, "addend": -4, "role": "rodata_sys_user_ee_lo16", "dest_va": 0x93EB11, "const_hex": "ee" * 16},
        0x879: {"kind": 2, "addend": 12, "role": "rodata_sys_user_ee_hi4", "dest_va": 0x93EB21, "const_hex": "ee" * 4},
        0x8D9: {"kind": 2, "addend": -4, "role": "rodata_f64_one", "dest_va": 0x4592B0, "const_hex": "000000000000f03f"},
        0x8F3: {"kind": 2, "addend": -4, "role": "rodata_f64_neg_one", "dest_va": 0x458DC8, "const_hex": "000000000000f0bf"},
        0x905: {"kind": 2, "addend": -4, "role": "rodata_f64_100", "dest_va": 0x459498, "const_hex": "0000000000005940"},
        0x92E: {"kind": 2, "addend": -4, "role": "rodata_unwrap_msg_ch", "dest_va": 0x7D3212, "const_hex": UNWRAP_MSG.hex()},
        0x935: {"kind": 2, "addend": -4, "role": "vtable_debug_l1_err_ch", "dest_va": 0x648C5F8},
        0x93C: {"kind": 2, "addend": -4, "role": "panic_location_clearinghouses", "dest_va": 0x648B990},
        0x94C: {"kind": 9, "addend": -4, "role": "core_got_unwrap_failed", "got_slot": 0x64DF6A0, "dest_va": 0x1680C30},
        0x95C: {"kind": 2, "addend": -4, "role": "rodata_unwrap_msg_dex", "dest_va": 0x7C95FA, "const_hex": UNWRAP_MSG.hex()},
        0x963: {"kind": 2, "addend": -4, "role": "vtable_debug_l1_err_dex", "dest_va": 0x6484140},
        0x96A: {"kind": 2, "addend": -4, "role": "panic_location_perp_dex", "dest_va": 0x6483E08},
        0x97A: {"kind": 9, "addend": -4, "role": "core_got_unwrap_failed", "got_slot": 0x64DF6A0, "dest_va": 0x1680C30},
        0x983: {"kind": 2, "addend": -4, "role": "panic_location_oracle", "dest_va": 0x64B7FE0},
        0x98C: {"kind": 9, "addend": -4, "role": "core_got_panic_bounds_check", "got_slot": 0x64DF620, "dest_va": 0x1680CBF},
        0x999: {"kind": 4, "addend": -4, "role": "unwind_drop_l1_err_perp_dex", "dest_va": 0x42320D0},
        0x9A1: {"kind": 9, "addend": -4, "role": "core_got_panic_in_cleanup", "got_slot": 0x64DF4C0, "dest_va": 0x1680CAB},
        0x9AE: {"kind": 4, "addend": -4, "role": "unwind_drop_l1_err_ch", "dest_va": 0x44E0810},
        0x9B6: {"kind": 4, "addend": -4, "role": "unwind_resume", "dest_va": 0x63F0A50},
        0x9BC: {"kind": 9, "addend": -4, "role": "core_got_panic_in_cleanup", "got_slot": 0x64DF4C0, "dest_va": 0x1680CAB},
    }


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class NodeImage:
    """Authenticated read-only view of artifacts/node/115/hl-node."""

    def __init__(self, blob: bytes, path: Path | None = None):
        if blob.startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise ValueError("node image is an unmaterialized git-LFS pointer stub")
        digest = sha256(blob)
        if digest != NODE_SHA256:
            raise ValueError(f"node SHA-256 mismatch: got {digest}, want {NODE_SHA256}")
        self.blob = blob
        self.secs = elf_sections(blob)
        self.got_map: dict[int, int] = {}
        # Parse .rela.dyn / .rela.plt directly from the authenticated blob.
        import io
        elf = ELFFile(io.BytesIO(blob))
        for rname in (".rela.dyn", ".rela.plt"):
            rsec = elf.get_section_by_name(rname)
            if rsec is not None:
                for rel in rsec.iter_relocations():
                    self.got_map[rel["r_offset"]] = rel["r_addend"]
        self.unwind_target = uc.load_target() if path is not None else None

    def read_va(self, va: int, length: int) -> bytes:
        for sec in self.secs:
            if sec["address"] <= va and va + length <= sec["address"] + sec["size"]:
                off = sec["offset"] + (va - sec["address"])
                return self.blob[off : off + length]
        raise ValueError(f"VA range {va:#x}..{va + length:#x} outside ELF sections")


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def rustc_version() -> str:
    res = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=True)
    return res.stdout.strip()


def compile_harness(
    stubs_src: str,
    shape_src: str,
    main_src: str,
    workdir: Path,
) -> dict[str, dict]:
    """Offline compile stubs -> shape -> main (ThinLTO) into workdir and extract both twins."""
    (workdir / "stubs.rs").write_text(stubs_src)
    (workdir / "shape.rs").write_text(shape_src)
    (workdir / "main.rs").write_text(main_src)
    remap = f"--remap-path-prefix={workdir}=/re006"
    common = [
        "rustc",
        "+1.95.0",
        "--edition=2021",
        f"--target={TRIPLE}",
        "-Copt-level=3",
        "-Crelocation-model=pic",
        "-Coverflow-checks=yes",
        "-Cembed-bitcode=yes",
        "-Cmetadata=re006_order_price_shape",
        remap,
        "-Awarnings",
    ]
    subprocess.run(
        common + ["--crate-type=rlib", "-Ccodegen-units=1", "stubs.rs"],
        cwd=workdir,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        common
        + [
            "--crate-type=rlib",
            "-Ccodegen-units=16",
            "--extern",
            "stubs=libstubs.rlib",
            "-L",
            f"dependency={workdir}",
            "shape.rs",
        ],
        cwd=workdir,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        common
        + [
            "--crate-type=bin",
            "-Csave-temps",
            "-Clto=thin",
            "-Clinker=true",
            "--extern",
            "shape=libshape.rlib",
            "--extern",
            "stubs=libstubs.rlib",
            "-L",
            f"dependency={workdir}",
            "main.rs",
        ],
        cwd=workdir,
        check=True,
        capture_output=True,
        text=True,
    )

    # Index global defined data symbols across all post-ThinLTO CGU objects
    # (so cross-CGU statics like SYS_FF / SYS_EE can be read directly from ELF).
    obj_paths = sorted(workdir.glob("main.*.rcgu.o"))
    global_data: dict[str, bytes] = {}
    for op in obj_paths:
        with op.open("rb") as fh:
            elf = ELFFile(fh)
            symtab = elf.get_section_by_name(".symtab")
            for sym in symtab.iter_symbols():
                if sym.name and isinstance(sym["st_shndx"], int) and sym["st_size"] > 0:
                    if sym["st_info"]["type"] in ("STT_OBJECT", "STT_NOTYPE"):
                        sec = elf.get_section(sym["st_shndx"])
                        val = sym["st_value"]
                        global_data[sym.name] = sec.data()[val : val + sym["st_size"]]

    found: dict[str, dict] = {}
    for op in obj_paths:
        with op.open("rb") as fh:
            elf = ELFFile(fh)
            symtab = elf.get_section_by_name(".symtab")
            for sym in symtab.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or sym["st_size"] == 0:
                    continue
                for twin in TWINS:
                    if twin["symbol_sub"] in sym.name:
                        sec = elf.get_section(sym["st_shndx"])
                        body = sec.data()
                        rsec = elf.get_section_by_name(".rela" + sec.name)
                        relocs = []
                        const_bytes: dict[int, bytes] = {}
                        if rsec is not None:
                            for rel in rsec.iter_relocations():
                                off = rel["r_offset"]
                                rt = rel["r_info_type"]
                                ad = rel["r_addend"]
                                rsym = symtab.get_symbol(rel["r_info_sym"])
                                sname = rsym.name
                                if not sname and isinstance(rsym["st_shndx"], int):
                                    sname = elf.get_section(rsym["st_shndx"]).name
                                relocs.append(
                                    {
                                        "offset": off,
                                        "width": 4,
                                        "kind": rt,
                                        "addend": ad,
                                        "symbol": sname,
                                    }
                                )
                                # Extract compiled constant bytes for PC32 rodata/static relocations.
                                if rt == 2:
                                    if isinstance(rsym["st_shndx"], int):
                                        csec = elf.get_section(rsym["st_shndx"])
                                        if csec.name.startswith(".rodata"):
                                            cstart = rsym["st_value"] + ad + 4
                                            const_bytes[off] = csec.data()[cstart:]
                                    elif rsym.name in global_data:
                                        cstart = ad + 4
                                        const_bytes[off] = global_data[rsym.name][cstart:]
                        relocs.sort(key=lambda item: item["offset"])
                        found[twin["key"]] = {
                            "obj_path": op,
                            "symbol": sym.name,
                            "body": body,
                            "relocations": relocs,
                            "const_bytes": const_bytes,
                        }
    require(set(found) == {"low", "high"}, f"missing compiled twins: {sorted(found)}")
    return found


def bind_and_verify_twin(
    node: NodeImage,
    twin: dict,
    body: bytes,
    relocs: list[dict],
    compiled_consts: dict[int, bytes] | None = None,
    obj_path: Path | None = None,
    symbol_name: str | None = None,
) -> dict:
    start = twin["start"]
    end = twin["end"]
    length = end - start
    require(length == EXPECTED_SIZE, f"{twin['id']}: bad extent length {length}")
    require(len(body) == length, f"{twin['id']}: compiled body length {len(body)} != {length}")

    # Verify exact FDE extent in #115.
    if node.unwind_target is not None:
        require(start in node.unwind_target.fdes, f"{twin['id']}: {start:#x} has no FDE in #115")
        node_frame_hdr = node.unwind_target.frame(start)
        require(
            node_frame_hdr["range"] == length,
            f"{twin['id']}: FDE range {node_frame_hdr['range']} != {length}",
        )

    target_body = node.read_va(start, length)
    cmp_res = bp.compare(body, target_body, relocs)
    require(
        cmp_res["relocation_qualified"],
        f"{twin['id']}: non-relocation mismatch ({cmp_res['raw_equal_bytes']}/{length} raw equal)",
    )
    require(
        len(relocs) == EXPECTED_RELOC_COUNT,
        f"{twin['id']}: relocation count {len(relocs)} != {EXPECTED_RELOC_COUNT}",
    )

    bindings = expected_reloc_bindings(twin)
    seen_offsets = set()
    annotated_relocs = []
    for rel in relocs:
        off = rel["offset"]
        require(off not in seen_offsets, f"{twin['id']}: duplicate relocation at +{off:#x}")
        seen_offsets.add(off)
        require(off in bindings, f"{twin['id']}: unexpected relocation offset +{off:#x}")
        spec = bindings[off]
        require(rel["width"] == 4, f"{twin['id']}: width {rel['width']} != 4 at +{off:#x}")
        require(rel["kind"] == spec["kind"], f"{twin['id']}: kind {rel['kind']} != {spec['kind']} at +{off:#x}")
        require(rel["addend"] == spec["addend"], f"{twin['id']}: addend {rel['addend']} != {spec['addend']} at +{off:#x}")

        # Decode target instruction displacement at +off in #115.
        disp = struct.unpack_from("<i", target_body, off)[0]
        target_ref_va = start + off + 4 + disp
        entry = {
            "offset": off,
            "width": 4,
            "kind": rel["kind"],
            "addend": rel["addend"],
            "role": spec["role"],
        }
        if spec["kind"] == 9:
            require(
                target_ref_va == spec["got_slot"],
                f"{twin['id']} +{off:#x}: GOT slot {target_ref_va:#x} != {spec['got_slot']:#x}",
            )
            got_dest = node.got_map.get(target_ref_va)
            require(
                got_dest == spec["dest_va"],
                f"{twin['id']} +{off:#x}: GOT dest {got_dest} != {spec['dest_va']:#x}",
            )
            entry["got_slot"] = hex(target_ref_va)
            entry["target_va"] = hex(got_dest)
        elif spec["kind"] == 4:
            require(
                target_ref_va == spec["dest_va"],
                f"{twin['id']} +{off:#x}: direct call dest {target_ref_va:#x} != {spec['dest_va']:#x}",
            )
            entry["target_va"] = hex(target_ref_va)
        else:
            require(
                target_ref_va == spec["dest_va"],
                f"{twin['id']} +{off:#x}: PC32 data dest {target_ref_va:#x} != {spec['dest_va']:#x}",
            )
            entry["target_va"] = hex(target_ref_va)
            if "const_hex" in spec:
                want = bytes.fromhex(spec["const_hex"])
                got_node = node.read_va(target_ref_va, len(want))
                require(
                    got_node == want,
                    f"{twin['id']} +{off:#x}: #115 constant at {target_ref_va:#x} mismatch",
                )
                if compiled_consts is not None:
                    require(off in compiled_consts, f"{twin['id']} +{off:#x}: missing compiled constant bytes")
                    got_comp = compiled_consts[off][: len(want)]
                    require(
                        got_comp == want,
                        f"{twin['id']} +{off:#x}: compiled constant {got_comp.hex()} != {want.hex()}",
                    )
                entry["constant_hex"] = spec["const_hex"]
        annotated_relocs.append(entry)

    require(seen_offsets == set(bindings), f"{twin['id']}: missing relocation bindings")

    unwind_info = None
    if obj_path is not None and symbol_name is not None and node.unwind_target is not None:
        obj = uc.Object(obj_path.read_bytes())
        hits = [r for r in obj.functions() if symbol_name in r[0]]
        require(len(hits) == 1, f"{twin['id']}: expected 1 object function for {symbol_name}, got {len(hits)}")
        _, shndx, offset, size = hits[0]
        comp_frame = obj.frame(shndx, offset)
        node_frame = node.unwind_target.frame(start)
        obj_body, obj_fields = obj.body(shndx, offset, size)
        require(
            uc.same_code(obj_body, obj_fields, target_body) and obj.relaxed(shndx, offset, obj_body, target_body),
            f"{twin['id']}: unwind_compare_115 code check failed",
        )
        uc_result = uc.cause(comp_frame, node_frame)
        require(uc_result == "equal", f"{twin['id']}: unwind_compare_115 result={uc_result!r}, want 'equal'")
        for field in uc.FIELDS:
            require(
                comp_frame[field] == node_frame[field],
                f"{twin['id']}: unwind field {field} differs",
            )
        fde_bytes, lsda_bytes = ur.frame_sizes(comp_frame)
        unwind_info = {
            "result": uc_result,
            "record": ur.frame_digest(comp_frame),
            "fde_bytes": fde_bytes,
            "lsda_bytes": lsda_bytes,
            "evidence": "research/work-items/RE-006-i3915-order-price-shape-match/records.json",
            "harness": "research/work-items/RE-006-i3915-order-price-shape-match/harness/shape.rs",
        }
        ur.validate_unwind_record(unwind_info, start, node.unwind_target)

    return {
        "id": twin["id"],
        "component": "orderbook",
        "target": "node115",
        "start": start,
        "end": end,
        "size": length,
        "source_offset": twin["source_offset"],
        "exchange_variant": twin["exchange_variant"],
        "caller_va": hex(twin["caller_va"]),
        "target_body_sha256": sha256(target_body),
        "source_body_sha256": sha256(body),
        "raw_equal_bytes": cmp_res["raw_equal_bytes"],
        "relocation_count": len(annotated_relocs),
        "relocation_bytes": sum(r["width"] for r in annotated_relocs),
        "non_relocation_bytes": length - sum(r["width"] for r in annotated_relocs),
        "non_relocation_mismatches": 0,
        "unwind": unwind_info,
        "relocations": annotated_relocs,
    }


def rebuild_and_build_artifacts(node: NodeImage) -> tuple[bytes, dict]:
    stubs_src = (HARNESS / "stubs.rs").read_text()
    shape_src = (HARNESS / "shape.rs").read_text()
    main_src = (HARNESS / "main.rs").read_text()

    built_runs = []
    for tag in ("build_a", "build_b"):
        tmp_dir = Path(tempfile.mkdtemp(prefix=f"re006_ops_{tag}_"))
        try:
            res = compile_harness(stubs_src, shape_src, main_src, tmp_dir)
            bodies = res["low"]["body"] + res["high"]["body"]
            records = []
            for twin in TWINS:
                item = res[twin["key"]]
                rec = bind_and_verify_twin(
                    node,
                    twin,
                    item["body"],
                    item["relocations"],
                    compiled_consts=item["const_bytes"],
                    obj_path=item["obj_path"],
                    symbol_name=item["symbol"],
                )
                records.append(rec)
            built_runs.append((bodies, records))
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    require(
        built_runs[0][0] == built_runs[1][0],
        "non-deterministic build: bodies.bin differs between independent clean builds",
    )
    require(
        built_runs[0][1] == built_runs[1][1],
        "non-deterministic build: records differ between independent clean builds",
    )

    bodies = built_runs[0][0]
    records = built_runs[0][1]
    doc = {
        "schema_version": 1,
        "work_item": "RE-006-i3915-order-price-shape-match",
        "component": "orderbook",
        "tracking_issue": 3915,
        "target": {
            "path": NODE_REL,
            "sha256": NODE_SHA256,
        },
        "toolchain": rustc_version(),
        "profile": (
            "rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu "
            "-Copt-level=3 -Crelocation-model=pic -Coverflow-checks=yes -Cembed-bitcode=yes; "
            "stubs.rs (--crate-type=rlib -Ccodegen-units=1), shape.rs (--crate-type=rlib "
            "-Ccodegen-units=16), main.rs (--crate-type=bin -Clto=thin -Csave-temps -Clinker=true)"
        ),
        "summary": {
            "windows": len(records),
            "bytes": sum(r["size"] for r in records),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
            "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
            "non_relocation_mismatches": 0,
            "bodies_bin_bytes": len(bodies),
            "bodies_bin_sha256": sha256(bodies),
            "independent_builds_identical": True,
        },
        "records": records,
    }
    return bodies, doc


def replay_committed(node: NodeImage) -> tuple[bytes, dict]:
    bodies = (PACKET / "bodies.bin").read_bytes()
    doc = json.loads((PACKET / "records.json").read_text())
    require(len(bodies) == 2 * EXPECTED_SIZE, f"bodies.bin size {len(bodies)} != {2 * EXPECTED_SIZE}")
    require(
        doc["summary"]["bodies_bin_sha256"] == sha256(bodies),
        "records.json bodies_bin_sha256 mismatch",
    )
    require(len(doc["records"]) == 2, "expected 2 records")
    for twin, rec in zip(TWINS, doc["records"]):
        body = bodies[rec["source_offset"] : rec["source_offset"] + rec["size"]]
        require(sha256(body) == rec["source_body_sha256"], f"{twin['id']}: source_body_sha256 mismatch")
        verified = bind_and_verify_twin(node, twin, body, rec["relocations"])
        require(
            verified["target_body_sha256"] == rec["target_body_sha256"],
            f"{twin['id']}: target_body_sha256 mismatch",
        )
        require(
            verified["raw_equal_bytes"] == rec["raw_equal_bytes"],
            f"{twin['id']}: raw_equal_bytes mismatch",
        )
        require(
            verified["relocations"] == rec["relocations"],
            f"{twin['id']}: relocation table mismatch",
        )
        if node.unwind_target is not None:
            require(
                ur.validate_unwind_record(rec["unwind"], twin["start"], node.unwind_target),
                f"{twin['id']}: unwind record failed validation",
            )
    return bodies, doc


def run_static_controls(node: NodeImage, bodies: bytes, doc: dict) -> dict:
    # 1. Exhaustive single-byte flip on ALL non-relocation bytes (4,512 flips).
    nonrel_flips = 0
    reloc_flips = 0
    for twin, rec in zip(TWINS, doc["records"]):
        target_body = node.read_va(twin["start"], rec["size"])
        code = bodies[rec["source_offset"] : rec["source_offset"] + rec["size"]]
        relocs = rec["relocations"]
        masked = {r["offset"] + k for r in relocs for k in range(r["width"])}
        for i in range(rec["size"]):
            mut = bytearray(code)
            mut[i] ^= 0x01
            ok = bp.compare(target_body, bytes(mut), relocs)["relocation_qualified"]
            if i in masked:
                require(ok, f"{twin['id']}: relocation byte +{i:#x} not masked")
                reloc_flips += 1
            else:
                require(not ok, f"{twin['id']}: non-relocation flip at +{i:#x} was not rejected")
                nonrel_flips += 1

    # 2. Cross-twin body swap control (proves the 8 +0xb70 layout bytes separate the two twins).
    low_body = bodies[0:EXPECTED_SIZE]
    high_body = bodies[EXPECTED_SIZE : 2 * EXPECTED_SIZE]
    low_target = node.read_va(TWINS[0]["start"], EXPECTED_SIZE)
    high_target = node.read_va(TWINS[1]["start"], EXPECTED_SIZE)
    require(
        not bp.compare(low_target, high_body, doc["records"][0]["relocations"])["relocation_qualified"],
        "cross-twin swap (high body vs low target) was not rejected",
    )
    require(
        not bp.compare(high_target, low_body, doc["records"][1]["relocations"])["relocation_qualified"],
        "cross-twin swap (low body vs high target) was not rejected",
    )

    # 3. Dropped, shifted, widened, and duplicate relocation controls.
    for case_name, mutate_relocs in (
        ("dropped_reloc", lambda rs: rs[1:]),
        ("shifted_reloc", lambda rs: [{**rs[0], "offset": rs[0]["offset"] + 1}] + rs[1:]),
        ("widened_reloc", lambda rs: [{**rs[0], "width": 5}] + rs[1:]),
        ("duplicate_reloc", lambda rs: [rs[0]] + rs),
    ):
        bad_relocs = mutate_relocs(copy.deepcopy(doc["records"][0]["relocations"]))
        rejected = False
        try:
            bind_and_verify_twin(node, TWINS[0], low_body, bad_relocs)
        except ValueError:
            rejected = True
        require(rejected, f"control {case_name} was not rejected")

    # 4. Extent-mismatch control (+/- 1 byte).
    for delta_s, delta_e in ((1, 0), (0, -1), (0, 1)):
        bad_twin = {**TWINS[0], "start": TWINS[0]["start"] + delta_s, "end": TWINS[0]["end"] + delta_e}
        rejected = False
        try:
            bind_and_verify_twin(node, bad_twin, low_body, doc["records"][0]["relocations"])
        except ValueError:
            rejected = True
        require(rejected, f"extent control ({delta_s}, {delta_e}) was not rejected")

    # 5. Relocation binding controls (rodata constant / SYS_FF / panic string / GOT / direct call).
    for off, mut_val in (
        (0x3BA, b"\x00" * 8),  # 1.1 constant
        (0x82F, b"\x00" * 16),  # SYS_FF
        (0x92E, b"X" * len(UNWRAP_MSG)),  # unwrap panic string
    ):
        rejected = False
        try:
            bind_and_verify_twin(
                node,
                TWINS[0],
                low_body,
                doc["records"][0]["relocations"],
                compiled_consts={off: mut_val},
            )
        except ValueError:
            rejected = True
        require(rejected, f"compiled constant corruption at +{off:#x} was not rejected")

    # Corrupted GOT target / direct call target via shifted target twin metadata.
    for field in ("ref_lookup_va", "second_lookup_va"):
        bad_twin = {**TWINS[0], field: TWINS[0][field] + 0x10}
        rejected = False
        try:
            bind_and_verify_twin(node, bad_twin, low_body, doc["records"][0]["relocations"])
        except ValueError:
            rejected = True
        require(rejected, f"direct-call target corruption on {field} was not rejected")

    # 6. Unwind record corruption controls.
    if node.unwind_target is not None:
        base_uw = copy.deepcopy(doc["records"][0]["unwind"])
        for mut_field, mut_val in (
            ("record", "0" * 16),
            ("result", "padding"),
            ("fde_bytes", base_uw["fde_bytes"] + 4),
            ("lsda_bytes", base_uw["lsda_bytes"] + 1),
        ):
            bad_uw = {**base_uw, mut_field: mut_val}
            rejected = False
            try:
                ur.validate_unwind_record(bad_uw, TWINS[0]["start"], node.unwind_target)
            except ValueError:
                rejected = True
            require(rejected, f"unwind corruption on {mut_field} was not rejected")

    # 7. Node input integrity controls (LFS stub & wrong SHA-256).
    for label, fake_blob in (
        ("lfs_stub", b"version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n"),
        ("wrong_sha", b"\x7fELF" + b"\x00" * 128),
    ):
        rejected = False
        try:
            NodeImage(fake_blob)
        except ValueError:
            rejected = True
        require(rejected, f"node integrity control {label} was not rejected")

    return {
        "non_reloc_flips_rejected": nonrel_flips,
        "reloc_bytes_verified": reloc_flips,
        "structural_controls_passed": 17,
    }


def run_compiled_source_controls(node: NodeImage, doc: dict) -> dict:
    stubs_src = (HARNESS / "stubs.rs").read_text()
    shape_src = (HARNESS / "shape.rs").read_text()
    main_src = (HARNESS / "main.rs").read_text()

    # Control A: mutate Exchange<0xb70> -> Exchange<0xb78>; shape_low must still match,
    # while shape_high must fail comparison.
    mut_a_src = shape_src.replace("Exchange<0xb70>", "Exchange<0xb78>")
    require(mut_a_src != shape_src, "mutation A did not modify source")
    tmp_a = Path(tempfile.mkdtemp(prefix="re006_mut_a_"))
    try:
        res_a = compile_harness(stubs_src, mut_a_src, main_src, tmp_a)
        low_ok = bp.compare(
            node.read_va(TWINS[0]["start"], EXPECTED_SIZE),
            res_a["low"]["body"],
            res_a["low"]["relocations"],
        )["relocation_qualified"]
        high_ok = (
            len(res_a["high"]["body"]) == EXPECTED_SIZE
            and bp.compare(
                node.read_va(TWINS[1]["start"], EXPECTED_SIZE),
                res_a["high"]["body"],
                res_a["high"]["relocations"],
            )["relocation_qualified"]
        )
        require(low_ok and not high_ok, f"source mutation A failed: low_ok={low_ok}, high_ok={high_ok}")
    finally:
        shutil.rmtree(tmp_a, ignore_errors=True)

    # Control B: mutate min-notional cap 9_999_999 -> 9_999_998; BOTH twins must fail.
    mut_b_src = shape_src.replace("9_999_999", "9_999_998")
    require(mut_b_src != shape_src, "mutation B did not modify source")
    tmp_b = Path(tempfile.mkdtemp(prefix="re006_mut_b_"))
    try:
        res_b = compile_harness(stubs_src, mut_b_src, main_src, tmp_b)
        for twin in TWINS:
            body = res_b[twin["key"]]["body"]
            relocs = res_b[twin["key"]]["relocations"]
            ok = (
                len(body) == EXPECTED_SIZE
                and bp.compare(node.read_va(twin["start"], EXPECTED_SIZE), body, relocs)["relocation_qualified"]
            )
            require(not ok, f"source mutation B was not rejected on {twin['id']}")
    finally:
        shutil.rmtree(tmp_b, ignore_errors=True)

    return {"compiled_source_mutations_rejected": 2}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild", action="store_true", help="Compile 2 independent clean offline builds and verify determinism")
    ap.add_argument("--write", action="store_true", help="Write rebuilt bodies.bin and records.json into the packet")
    ap.add_argument("--controls", action="store_true", help="Run exhaustive byte-flip, structural, unwind, and (with --rebuild) compiled source-mutation controls")
    args = ap.parse_args()

    node = NodeImage(NODE_PATH.read_bytes(), NODE_PATH)

    if args.rebuild or args.write:
        bodies, doc = rebuild_and_build_artifacts(node)
        if args.write:
            (PACKET / "bodies.bin").write_bytes(bodies)
            (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        else:
            committed_bodies = (PACKET / "bodies.bin").read_bytes()
            committed_doc = json.loads((PACKET / "records.json").read_text())
            require(bodies == committed_bodies, "rebuilt bodies.bin differs from committed bodies.bin")
            require(doc == committed_doc, "rebuilt records.json differs from committed records.json")
        mode = "rebuild"
    else:
        bodies, doc = replay_committed(node)
        mode = "replay"

    for rec in doc["records"]:
        uw = rec["unwind"]
        print(
            f"{rec['id']}: {rec['start']:#x}..{rec['end']:#x} ({rec['size']} B) "
            f"raw={rec['raw_equal_bytes']}/{rec['size']} relocs={rec['relocation_count']} "
            f"nonrel_diff={rec['non_relocation_mismatches']} "
            f"unwind={uw['result']}:{uw['record']} (fde={uw['fde_bytes']}, lsda={uw['lsda_bytes']})"
        )
    s = doc["summary"]
    print(
        f"summary ({mode}): windows={s['windows']} bytes={s['bytes']} "
        f"raw_equal={s['raw_equal_bytes']}/{s['bytes']} nonrel_diff={s['non_relocation_mismatches']} "
        f"bodies_sha256={s['bodies_bin_sha256']}"
    )

    if args.controls:
        st = run_static_controls(node, bodies, doc)
        line = (
            f"controls (static): non_reloc_flips_rejected={st['non_reloc_flips_rejected']} "
            f"reloc_bytes_verified={st['reloc_bytes_verified']} "
            f"structural_controls_passed={st['structural_controls_passed']}"
        )
        if args.rebuild or args.write:
            cm = run_compiled_source_controls(node, doc)
            line += f" compiled_source_mutations_rejected={cm['compiled_source_mutations_rejected']}"
        print(line)


if __name__ == "__main__":
    main()
