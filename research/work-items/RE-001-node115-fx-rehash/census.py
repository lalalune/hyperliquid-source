"""Static #115 rehash callback comparison. Run at repository root."""
import hashlib
import json
from io import BytesIO
import os
import struct
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path("tools").resolve()))
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-fx-rehash-"
CRATES = {
    "hashbrown-0.14.5": "e5274423e17b7c9fc20b6e7e208532f9b19825d82dfd615708b70edd83df41f1",
    "hashbrown-0.15.2": "bf151400ff0baff5465007dd2f3e717f3fe502074ca563069ce3a6629d07b289",
    "rustc-hash-2.1.0": "c7fb8039b3032c191086b10f11f319a6e99e1e82889c5cc6046f515c9db1d497",
    "rustc-hash-2.1.1": "357703d41365b4b27c590e3ed91eabb1b663f07c4c084095e60cbed4362dff0d",
}
RUST = "rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --crate-type=rlib"
CASES = [
    (0x155bf30, 0x155c0bf, 0x1556cb0, 0x1556d38, 80, "(&str, u32)"),
    (0x155c0c0, 0x155c245, 0x1559270, 0x15592fd, 632, "String"),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def rebuild(hb=None, fx="2.1.0"):
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    with TemporaryDirectory(dir="work") as tmp:
        externs = []
        for name in (["hashbrown-" + hb] if hb else []) + ["rustc-hash-" + fx]:
            archive = next(cache.glob("*/" + name + ".crate"), None)
            require(archive and sha(archive.read_bytes()) == CRATES[name], name + " cache/digest")
            with tarfile.open(archive) as tar:
                tar.extractall(tmp, filter="data")
            crate = name.rsplit("-", 1)[0].replace("-", "_")
            lib = "lib" + crate + ".rlib"
            subprocess.run([*RUST.split(), "--crate-name", crate, name + "/src/lib.rs",
                            "-o", lib], cwd=tmp, check=True)
            externs.extend(["--extern", crate + "=" + lib])
        source = (HERE / "probe.rs").read_text(encoding="utf-8")
        if hb:
            source = source.replace("std::collections::HashMap", "hashbrown::HashMap")
        (Path(tmp) / "probe.rs").write_text(source, encoding="utf-8")
        subprocess.run([*RUST.split(), *externs, "--emit=obj", "probe.rs",
                        "-o", "probe.o"], cwd=tmp, check=True)
        with (Path(tmp) / "probe.o").open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            eh = elf.get_section_by_name(".eh_frame").data()
            rels = list(elf.get_section_by_name(".rela.eh_frame").iter_relocations())
            result = {}
            for s in symbols.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or "14reserve_rehash28_" not in s.name:
                    continue
                idx = s["st_shndx"]
                sec = elf.get_section(idx)
                require(s["st_value"] == 0 and s["st_size"] == sec.data_size, "partial symbol")
                require(not elf.get_section_by_name(".rela" + sec.name), "text relocation")
                rel, = [r for r in rels if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                require(rel["r_info_type"] == 2 and rel["r_addend"] == 0, "FDE relocation")
                f = rel["r_offset"] - 8
                cie = f + 4 - int.from_bytes(eh[f+4:f+8], "little")
                size = int.from_bytes(eh[f:f+4], "little") + 4
                require(sec.data_size not in result, "ambiguous callback")
                result[sec.data_size] = (s.name, sec.data(), eh[cie:cie+24], eh[f:f+size])
            require(set(result) == {399, 389}, "callback lengths")
            return result


def compare():
    node = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha(node) == TARGET, "wrong target")
    frames = {r["start"]: r for r in fde_extents(node)[1]}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decode(va):
        end = frames[va]["end"]
        items = {i.address: i for i in md.disasm(node[va-4096:end-4096], va)}
        require(sum(i.size for i in items.values()) == end-va, "incomplete decode")
        return items

    elf = ELFFile(BytesIO(node))
    loc = 0x641cc98
    off, = elf.address_offsets(loc)
    rel, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == loc]
    path = b"/rust/deps/hashbrown-0.16.1/src/raw/mod.rs"
    require(rel["r_info_type"] == 8 and rel["r_addend"] == 0x43acee
            and node[0x43acee:0x43acee+len(path)] == path
            and struct.unpack_from("<QII", node, off+8) == (len(path), 37, 40), "Location")
    inner = decode(0x1542df0)
    for site, op in [(0x1542dfe, "mov qword ptr [rsp + 8], rdx"),
                     (0x1542ee4, "mov rsi, rbx"), (0x1542ee7, "mov rdx, r13"),
                     (0x1542eea, "call qword ptr [rsp + 8]")]:
        require(inner[site].mnemonic + " " + inner[site].op_str == op, "callback dispatch")
    compiled = rebuild()
    require(compiled == rebuild(), "build drift")
    alt = rebuild(hb="0.15.2")
    older = rebuild(hb="0.14.5")
    negative = rebuild(fx="2.1.1")
    bodies, records = b"", []
    for start, end, caller, lea, width, key in CASES:
        frame = frames[start]
        require(frame["section"] == ".text" and frame["end"] == end and frame["lsda"] is None, "extent")
        block = decode(caller)
        site = 0x155723c if width == 80 else 0x155979f
        reference = block[site]
        require(reference.mnemonic == "lea" and reference.op_str.startswith("rdx, [rip + ")
                and site+reference.size+reference.disp == loc, "panic Location reference")
        load, arg, call = block[lea], block[lea+19], block[lea+24]
        require(load.mnemonic == "lea" and load.op_str.startswith("rdx, [rip + ")
                and lea+load.size+load.disp == start, "callback xref")
        require(arg.mnemonic == "mov" and arg.op_str == "ecx, " + hex(width)
                and call.mnemonic == "call" and call.op_str == "0x1542df0", "rehash call")
        ins = decode(start)
        for i in ins.values():
            require(i.mnemonic != "call" and "rip" not in i.op_str, "external operand")
            if i.mnemonic.startswith("j"):
                require(int(i.op_str, 16) in ins, "branch boundary")
        require(any(i.mnemonic == "ret" for i in ins.values())
                and list(ins.values())[-1].mnemonic == "jmp", "exit and final backedge")
        size = end-start
        symbol, body, cie, fde = compiled[size]
        target = node[start-4096:end-4096]
        require(body == target == alt[size][1] == older[size][1] and node.count(body) == 1, "raw or uniqueness")
        c, f = frame["cie"], frame["fde"]
        uf = node[f:f+len(fde)]
        require(cie == node[c:c+24] and fde[:4] == uf[:4] and fde[12:] == uf[12:], "CFI")
        other = negative[size][1]
        diff = [j for j in range(size) if other[j] != target[j]]
        rotate, = [i for i in ins.values() if i.mnemonic == "rol"]
        require(rotate.op_str == "rax, 0x14" and diff == [rotate.address + rotate.size - 1 - start]
                and other[diff[0]] == 26, "rotation control")
        require(body != target[:-1] and body != node[start-4095:end-4095], "controls")
        for j in range(size):
            bad = bytearray(body)
            bad[j] ^= 1
            require(bad != target, "corruption accepted")
        records.append(dict(start=start, end=end, file_offset=start-4096, frame=frame,
                            symbol=symbol, key_model=key, bucket_width=width, caller=hex(caller),
                            lea=hex(lea), call=hex(call.address),
                            site_bytes=node[lea-4096:call.address+5-4096].hex(),
                            source_offset=len(bodies), instructions=len(ins), relocations=[],
                            raw_equal=size, source_body_sha256=sha(body), target_body_sha256=sha(target),
                            cie=cie.hex(), source_fde=fde.hex(), target_fde=uf.hex(),
                            location_lea=hex(site), hashbrown_0145_sha256=sha(older[size][1]),
                            hashbrown_0152_sha256=sha(alt[size][1]),
                            rejected=dict(short=True, shifted=True, flips=size,
                                          fx_211_sha256=sha(other), fx_211_diff_offsets=diff)))
        bodies += body
    report = dict(target_sha256=TARGET, crates=CRATES, compiler=RUST, builds=2,
                  probe_sha256=sha((HERE / "probe.rs").read_bytes()),
                  dispatch=node[0x1542ee0-4096:0x1542eee-4096].hex(), records=records)
    return bodies, json.dumps(report, indent=2).encode() + b"\n"


def build_delta(records, bodies_sha, census_sha):
    code, evidence = str(HERE / "bodies.bin"), str(HERE / "census.json")
    windows = []
    for r in records:
        require(r["source_body_sha256"] == r["target_body_sha256"], "mismatch")
        windows.append(dict(
            id=WINDOW_PREFIX + format(r["start"], "x"),
            label=f"hashbrown reserve_rehash callback using FxHasher ({r['key_model']}, {r['bucket_width']} B)",
            component="foundation", dependency="rust-std", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=code, encoding="binary", offset=r["source_offset"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="sysroot-crate rebuild", evidence=evidence,
            boundary_basis="Complete .text FDE, internal branches, rehash callback pointer and raw-equal rustc 1.95.0 STT_FUNC."))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def register():
    from register_census_delta import register as add
    add(HERE.resolve())
    path = Path("research/byte-windows.json")
    reg = json.loads(path.read_text(encoding="utf-8"))
    shard = Path("research/byte-windows/dep-rust-std.json")
    require(str(shard) in reg["shards"], "missing shard")
    doc = json.loads(shard.read_text(encoding="utf-8"))
    rows = reg["windows"][-len(CASES):]
    require([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a, *_ in CASES],
            "unexpected delta")
    doc["windows"].extend(rows)
    del reg["windows"][-len(CASES):]
    for file, payload in [(shard, doc), (path, reg)]:
        file.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    body, report = compare()
    for name, content in [("bodies.bin", body), ("census.json", report)]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        require(content == (HERE / name).read_bytes(), "stale " + name)
    if "--register" in sys.argv:
        register()
    print("node115", TARGET)
    for r in json.loads(report)["records"]:
        print(hex(r["start"]), "raw", r["raw_equal"], "of", r["end"] - r["start"],
              "rustc-hash 2.1.1 differences", len(r["rejected"]["fx_211_diff_offsets"]))
