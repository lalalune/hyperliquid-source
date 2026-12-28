"""Authenticate the #115 name table's rehash callbacks and unwind edge."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REG = runpy.run_path(str(HERE.parent / "RE-001-node115-lock-registry/rebuild.py"))
NAME, LIFE, PREV, MD = (REG[k] for k in ("NAME", "LIFE", "PREV", "MD"))
sha, read_va, require = (REG[k] for k in ("sha", "read_va", "require"))
decode_lsda = runpy.run_path(str(ROOT / "tools/foundation_lsda_call_site.py"))["decode_lsda"]
ROW, GUARD, HASH = 0x154d280, 0x154eee0, 0x155b8b0
INNER, GROW = 0x1542df0, REG["GROW"]


def build(out):
    NAME["build"](out)
    deps = out / "release/deps"
    flags = ["rustc", "+1.95.0", "--edition=2024", "--crate-name", "registry_probe",
             "-C", "opt-level=3", "-C", "lto=thin", "-C", "save-temps=yes",
             "-C", "codegen-units=1", "-C", "overflow-checks=off", "-C", "relocation-model=pie",
             "-L", f"dependency={deps}"]
    for crate in ("node115_base", "parking_lot", "rustc_hash", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{crate}-*.rlib")
        flags.extend(["--extern", f"{crate}={lib}"])
    objects = {}
    for mode, extra in [("normal", []), ("exposed", ["-C", "link-dead-code=yes"])]:
        folder = out / mode
        folder.mkdir(exist_ok=True)
        subprocess.run([*flags, *extra, "--out-dir", folder, HERE.relative_to(ROOT) / "probe.rs"],
                       cwd=ROOT, check=True)
        obj, = folder.glob("registry_probe.registry_probe.*.rcgu.o")
        objects[mode] = NAME["Object"](obj.read_bytes())
    return objects


def check_landing(raw, va):
    table = decode_lsda(raw, va, va)
    require(table["header"]["lpstart_encoding"] == 0xff, "implicit function base")
    call = 0x1542eea - INNER
    row, = (r for r in table["call_sites"]
            if r["start_offset"] <= call < r["start_offset"] + r["byte_length"])
    require(row["action"] == 0 and INNER + int(row["landing_pad"], 16) == 0x1543063,
            "hash callback cleanup")
    return table


def native_edges(image, frames, links):
    # Key observations are instructions in the owning FDE, including the actual
    # register and stack-slot transfers from reserve to the indirect callbacks.
    records = []
    for start, sites in [
        (REG["REGISTER"], [0x154cc34, 0x154cc42, 0x154cc4c]),
        (GROW, [0x1559ea3, 0x1559ea6, 0x1559ecd, 0x1559ed0, 0x1559ed3,
                0x1559f08, 0x1559f0f, 0x1559f1b, 0x1559f20]),
        (INNER, [0x1542dfe, 0x1542e07, 0x1542e1d, 0x1542e20, 0x1542ec5, 0x1542eca,
                 0x1542ecf, 0x1542ee0, 0x1542ee4, 0x1542ee7, 0x1542eea, 0x1543063,
                 0x1543066, 0x154306b, 0x1543073]),
        (GUARD, [0x154eeee, 0x154ef01, 0x154ef43, 0x154ef4b, 0x154ef56, 0x154ef5b, 0x154ef83]),
    ]:
        code = read_va(image, start, frames[start]["end"] - start)
        insns = {i.address: i for i in MD.disasm(code, start)}
        for pc in sites:
            ins = insns[pc]
            records.append(dict(owner=hex(start), site=hex(pc), instruction=f"{ins.mnemonic} {ins.op_str}",
                                raw=ins.bytes.hex()))
        if start == REG["REGISTER"]:
            reg, call = insns[0x154cc34], insns[0x154cc4c]
            require(reg.address + reg.size + reg.disp == REG["NAMES"] + 8
                    and links[call.address + call.size + call.disp] == GROW, "name reserve")
        elif start == GROW:
            for pc, dest in [(0x1559f08, HASH), (0x1559f0f, ROW)]:
                i = insns[pc]
                require(pc + i.size + i.disp == dest, "callback address")
            require(insns[0x1559f1b].operands[1].imm == 56 and
                    insns[0x1559f20].operands[0].imm == INNER, "in-place rehash")
        elif start == INNER:
            require(insns[0x154306b].operands[0].imm == GUARD, "scope guard")

    va = frames[INNER]["lsda"]
    require(va == 0x17940c, "rehash LSDA")
    raw = read_va(image, va, 33)  # header and ULEB call-site table
    table = check_landing(raw, va)
    require(raw[13:15] == b"\xf3\x04", "cleanup offset")
    damaged = bytearray(raw)
    damaged[13] -= 1
    try:
        check_landing(damaged, va)
    except ValueError as exc:
        require(str(exc) == "hash callback cleanup", "wrong control rejection")
    else:
        raise ValueError("shifted cleanup accepted")
    return dict(instructions=records, lsda=hex(va), table=table, rejected_landing="0x1543062")


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115")
    _, extents, _ = PREV["fde_extents"](image)
    frames = {f["start"]: f for f in extents if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)
    edges = native_edges(image, frames, links)
    objects = build(out)

    def symbol(mode, marker):
        s, = (s for s in objects[mode].syms if s[1] == 2 and s[4] and marker in s[0])
        return s

    windows, bodies = [], bytearray()
    for va, mode, marker in [(ROW, "normal", "LockIdRef$C$alloc..string..String"),
                             (GUARD, "exposed", "drop_in_place$LT$hashbrown..scopeguard..ScopeGuard"),
                             (HASH, "exposed", "14reserve_rehash28_")]:
        obj, s = objects[mode], symbol(mode, marker)
        code = obj.symbol_bytes(s)
        native = read_va(image, va, frames[va]["end"] - va)
        rels = [dict(offset=x, kind=k, width=4, addend=a, source_symbol=NAME["name"](obj, ref))
                for x, k, a, ref in obj.rels(s[2])]
        result = PREV["compare"](code, native, rels)
        require(result["relocation_qualified"], f"{va:#x} whole body")
        cfi = LIFE["program_frames"](image, frames[va], obj, s)
        require(cfi["source_cie"] == cfi["target_cie"] and cfi["lsda"] is None, "unwind")
        win = dict(start=hex(va), mode=mode, symbol=s[0], offset=len(bodies),
                   body_sha256=sha(code), native_sha256=sha(native), comparison=result,
                   relocations=rels, unwind=cfi)
        if va == ROW:
            require(rels == [dict(offset=17, kind=9, width=4, addend=-4, source_symbol="_rjem_sdallocx")],
                    "row deallocator")
            ins = next(MD.disasm(native[15:], va+15))
            slot = ins.address + ins.size + ins.disp
            require(ins.mnemonic == "jmp" and slot == 0x64df4a0 and links[slot] == 0x635de30,
                    "deallocator GOT slot")
            win["deallocator"] = [hex(slot), hex(links[slot])]
        else:
            require(not rels and code == native, "unmasked bytes")
        if va == HASH:
            shim, = (t for t in obj.syms if t[1] == 2 and "vtable.shim" in t[0] and t[4] == len(code)
                     and obj.symbol_bytes(t) == code)
            win["alias"] = dict(symbol=shim[0])
            pos = 0x155ba16 - HASH
            require(code[pos:pos+4] == bytes.fromhex("48c1c014"), "Fx hash rotation")
            changed = bytearray(code)
            changed[pos+3] = 26
            control = PREV["compare"](changed, native, rels)
            require(control["non_relocation_difference_offsets"] == [pos+3], "rotation mutation")
            win["rejected_rotation_offset"] = pos+3
        bodies.extend(code)
        windows.append(win)
        print(f"{va:#x}: {result['raw_equal_bytes']}/{len(code)} raw, {len(rels)} RELA, CIE and CFI verified")

    # Preserve negative comparisons from the same exposed build.
    partial = []
    for va, marker, file in [(GROW, "14reserve_rehash17", "reserve.bin"),
                             (INNER, "15rehash_in_place17", "inner.bin")]:
        s = symbol("exposed", marker)
        raw = objects["exposed"].symbol_bytes(s)
        native = read_va(image, va, frames[va]["end"]-va)
        (out / file).write_bytes(raw)
        partial.append(dict(start=hex(va), symbol=s[0], body_sha256=sha(raw), source_bytes=len(raw),
                            native_sha256=sha(native), target_bytes=len(native)))
        print(f"{va:#x}: excluded {len(raw)} source vs {len(native)} target bytes")
    report = dict(target_sha256=sha(image), edges=edges, windows=windows, excluded=partial,
                  lockfile_sha256=sha((NAME["HERE"] / "Cargo.lock").read_bytes()),
                  compiler=subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    (out / "bodies.bin").write_bytes(bodies)
    (out / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Rejected rotation 26 and shifted landing pad. Three distinct FDEs.")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    result = run(dest)
    NAME["verify_replay"](json.loads((HERE / "comparison.json").read_bytes()), result)
    for archive in ("bodies.bin", "reserve.bin", "inner.bin"):
        require((HERE / archive).read_bytes() == (dest / archive).read_bytes(), archive)
    print("All three compiler archives and the comparison report reproduced")
