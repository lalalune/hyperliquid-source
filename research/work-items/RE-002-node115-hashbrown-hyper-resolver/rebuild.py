"""RE-002 #3929. Recover HttpConnector's call cleanup with pinned Hyper sources."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile
from io import BytesIO

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKAGE = "hyper-0.14.16"
PIN = "b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55"
PATCH = ITEMS / "RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch"
NEAR = ITEMS / "RE-002-i3929-p01-hyper-fork-near"
ORDER = NEAR / "field-order.patch"
W2B = ITEMS / "RE-001-node115-wave20-unattributed-a-census/harness/thinlto_w2b"
PRIOR = ITEMS / "RE-002-i3929-harness-same-extent-census"
FEATURES = "client default full h2 http1 http2 runtime server socket2 stream tcp".split()
PLATFORM = "x86_64-unknown-linux-gnu"
RUSTC = ["rustc", "+1.95.0", "--target", PLATFORM, "-Copt-level=3", "-Coverflow-checks=yes"]
EXTERNS = """
pin_project_lite-35ea5202748b586c
futures_core-cb21b99fb009cc79
tower_service-5aaf72a7e0d75cfe
futures_channel-3a6652be3daef6a6
socket2-b117bc6edcb4f582
bytes-8a1f1116ca1c6db4
http-1faa391bd05f98c0
httparse-282d5ee7bf334b6a
httpdate-c4295cb16b940ee2
http_body-eee84679f0b84281
itoa-4e5b12d593c61a18
tokio-93dd2d683f4764c1
futures_util-e7934f3b5fd3bdb7
h2-e970aeea5f406b2b
tracing-d8445b250f329bd6
want-fe3fa3691895443e
tikv_jemallocator-cec447e67985f2de
""".split()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def prepare(archive, root, profile):
    require(digest(archive.read_bytes()) == PIN, "Hyper archive")
    with tarfile.open(archive) as tar:
        tar.extractall(root, filter="data")
    src = root / PACKAGE
    patches = [PATCH] if profile in ("early", "late_only") else [PATCH, ORDER]
    for patch in patches:
        subprocess.run(["patch", "-s", "-p1", "--fuzz=0", "-i", str(patch)], cwd=src, check=True)
    path = src / "src/client/connect/http.rs"
    if profile in ("late", "late_only"):
        data = path.read_text(encoding="utf-8")
        line = "        let dst_url = dst.to_string();\n"
        marker = "        let c = ConnectingTcp::new(dst_url"
        require(data.count(line) == data.count(marker) == 1, "fork layout")
        path.write_text(data.replace(line, "").replace(marker, line + marker), encoding="utf-8")
    return src, digest(path.read_bytes())


def compile_probe(target, archive, out, profile):
    deps = target / PLATFORM / "release/deps"
    flags = ["-L", f"dependency={deps}", "-L", f"dependency={target}/release/deps"]
    profile_dir = out / profile
    profile_dir.mkdir()
    with TemporaryDirectory(dir=out) as tmp:
        top = Path(tmp)
        src, pin = prepare(archive, top, profile)
        cmd = [*RUSTC, "--crate-name", "hyper", "--edition", "2018", "--crate-type", "lib",
               "-Ccodegen-units=16", "-Clinker-plugin-lto", "-Cmetadata=115", "--cap-lints", "allow",
               *flags, "--out-dir", str(top)]
        for feature in FEATURES:
            cmd.extend(["--cfg", f'feature="{feature}"'])
        for name in EXTERNS[:-1]:
            cmd.extend(["--extern", f"{name.split('-')[0]}={deps}/lib{name}.rlib"])
        subprocess.run([*cmd, "src/lib.rs"], cwd=src, check=True)
        subprocess.run([*RUSTC, "--crate-name", "result_probe", "--edition", "2021", "-Ccodegen-units=16",
                        "--emit=link", "-Clto=thin", "-Csave-temps", "--out-dir", str(top), *flags, "--extern",
                        f"hyper={top}/libhyper.rlib", "--extern", f"tikv_jemallocator={deps}/lib{EXTERNS[-1]}.rlib",
                        "probe.rs"], cwd=HERE, check=True)
        for f in top.glob("result_probe.*.rcgu.o"):
            if f.name.startswith(("result_probe.hyper.", "result_probe.result_probe.")):
                shutil.copyfile(f, profile_dir / f.name)
    print(profile, pin, flush=True)
    return pin



STARTS = (0x15A9C50, 0x174D9C0, 0x2AA31B0)
URI = (0x15AB130, 0x174DD00, 0x2AAE2F0)
DNS = (0x15A9730, 0x174D750, 0x2A9DED0)
TCP = (0x15A8900, 0x174CCC0, 0x2A938C0)
PARENT = "drop_in_place$LT$$LT$hyper..client..connect..http..HttpConnector"
CHILD = "drop_in_place$LT$hyper..client..connect..http..ConnectingTcp..connect.."
KIND = {70: "drop_slow", 85: "uri", 97: "resolve", 111: "connect", 130: "uri", 160: "drop_slow",
        192: "uri", 200: "panic", 211: "uri", 239: "drop_slow", 247: "resume", 253: "panic"}


def functions(folder):
    units = {}
    for path in sorted(folder.glob("*.rcgu.o")):
        elf = ELFFile(BytesIO(path.read_bytes()))
        sym = elf.get_section_by_name(".symtab")
        rel = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
        for s in sym.iter_symbols():
            index = s["st_shndx"]
            if s["st_info"]["type"] != "STT_FUNC" or not isinstance(index, int):
                continue
            section = elf.get_section(index)
            if s["st_size"] not in (158, 257, 375, 179, 491, 498, 107, 267, 493, 953, 1415, 166):
                continue
            require(s["st_value"] == 0 and s["st_size"] == section.data_size, "function extent")
            fields = []
            if index in rel:
                for f in rel[index].iter_relocations():
                    ref = sym.get_symbol(f["r_info_sym"])
                    name = ref.name or elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                    fields.append(dict(offset=f["r_offset"], width=4, kind=f["r_info_type"],
                                       addend=f["r_addend"], symbol=name))
            require(s.name not in units, "duplicate function")
            units[s.name] = section.data(), fields
    return units


def stable(name):
    return re.sub(r"17h[0-9a-f]{16}E$", "", name.split(".llvm.")[0])


def pick(units, token):
    name, = [name for name in units if token in name]
    return (name, *units[name])


def previous(packet, a, code):
    rows = json.loads((packet / "census.json").read_bytes())["records"]
    row, = [r for r in rows if r["start"] == a]
    pos = row["source_offset"]
    data = (packet / "bodies.bin").read_bytes()[pos:pos+row["bytes"]]
    require(digest(data) == row["source_body_sha256"] and digest(code(a)) == row["target_body_sha256"],
            "historical evidence")
    return row, data


def bindings(image):
    elf = ELFFile(BytesIO(image))
    dyn = elf.get_section_by_name(".dynsym")
    got = {a: b for a, kind, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if kind == 8}
    require(got[0x64DFD80] == 0x2E8A280 and got[0x64DF4C0] == 0x1680CAB, "GOT entries")
    resume, = [r["r_offset"] for r in elf.get_section_by_name(".rela.plt").iter_relocations()
               if r["r_info_type"] == 7 and dyn.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    plt = elf.get_section_by_name(".plt")
    i = 0x63F0A50 - plt["sh_addr"]
    require(0 <= i < plt["sh_size"] - 5 and plt.data()[i:i+2] == b"\xff\x25"
            and 0x63F0A56 + struct.unpack_from("<i", plt.data(), i+2)[0] == resume, "unwind PLT")
    return {"0x64dfd80": hex(got[0x64DFD80]), "0x64df4c0": hex(got[0x64DF4C0]),
            "0x63f0a50": dict(slot=hex(resume), symbol="_Unwind_Resume")}


def check_objects(out, pins):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "wrong node")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    _, frames, _ = fde_extents(image)
    spans = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    def code(a):
        return image[a-bias:spans[a]-bias]

    def matching(data, fields):
        return [a for a, end in spans.items() if end - a == len(data)
                and compare(data, code(a), fields)["relocation_qualified"]]

    profiles = {}
    for profile, length, child_length in (("early", 158, 491), ("ordered", 158, 498),
                                          ("late_only", 257, 491), ("late", 257, 498)):
        units = functions(out / profile)
        name, data, fields = pick(units, PARENT)
        connect, local, local_fields = pick(units, CHILD)
        require((len(data), len(local)) == (length, child_length), "profile extents")
        hits = matching(data, fields)
        require(hits == (list(STARTS) if profile.startswith("late") else []), "unexpected extent matches")
        require(not matching(local, local_fields), "local connect control")
        profiles[profile] = dict(http_rs=pins[profile], compiler_sha256=digest(data), bytes=length,
                                 matching_fdes=[hex(a) for a in hits], connect_bytes=child_length,
                                 connect_sha256=digest(local), connect_matching_fdes=[])
        print(profile, length, "bytes", len(hits), "matching extents, connect child", child_length)
    require(profiles["late_only"]["compiler_sha256"] == profiles["late"]["compiler_sha256"]
            and profiles["early"]["compiler_sha256"] == profiles["ordered"]["compiler_sha256"],
            "field order alone should not change this parent")
    require(data[7:14] == bytes.fromhex("0fb687980e0000"), "state byte displacement")
    require([f["offset"] for f in fields] == list(KIND), "call fields")
    require(all(f["addend"] == -4 and f["kind"] == (9 if KIND[f["offset"]] in ("drop_slow", "panic") else 4)
                and data[f["offset"]:f["offset"]+4] == bytes(4) for f in fields), "unplaced compiler bytes")
    by_role = {}
    for f in fields:
        role = KIND[f["offset"]]
        require(by_role.setdefault(role, f["symbol"]) == f["symbol"], role)
    require(by_role["resume"] == "_Unwind_Resume" and "panic_in_cleanup" in by_role["panic"] and
            "9drop_slow" in by_role["drop_slow"] and "http..uri..Uri" in by_role["uri"] and
            "dns..resolve" in by_role["resolve"] and by_role["connect"] == connect, "compiler referents")
    helpers = {}
    for role, addrs in [("drop_slow", (0x2E8A280,)), ("uri", URI), ("resolve", DNS)]:
        body, rels = units[by_role[role]]
        domain = matching(body, rels)
        require(set(addrs) <= set(domain), role)
        helpers[role] = dict(compiler_sha256=digest(body), matching_fdes=[hex(a) for a in domain],
                             raw_equal_bytes=[compare(body, code(a), rels)["raw_equal_bytes"] for a in addrs])
    record, body = previous(NEAR, TCP[0], code)
    require(stable(record["source_symbol"]) == stable(connect) and matching(body, record["relocations"]) == list(TCP),
            "separate 533-byte connect candidate")
    helpers["connect"] = dict(source=record["id"], compiler_sha256=digest(body), matching_fdes=[hex(a) for a in TCP],
                              raw_equal_bytes=[compare(body, code(a), record["relocations"])["raw_equal_bytes"] for a in TCP])
    make, make_raw, make_fields = pick(units, "8make_mut17h")
    clone, clone_raw, clone_fields = pick(units, "17clone_from_ref_in17h")
    require(matching(make_raw, make_fields) == [0x15AE6E0] and matching(clone_raw, clone_fields) == [0x15C2B10],
            "configuration helpers")
    make_edges = {f["offset"]: f["symbol"] for f in make_fields}
    require(make_edges[59] == clone and make_edges[77] == by_role["drop_slow"], "shared Arc references")
    helpers["config"] = [dict(start=a, symbol=stable(s), compiler_sha256=digest(b),
                             comparison=compare(b, code(a), rs))
                         for a, s, b, rs in [(0x15AE6E0, make, make_raw, make_fields),
                                             (0x15C2B10, clone, clone_raw, clone_fields)]]
    masked = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    rows = []
    for a, uri, dns, tcp in zip(STARTS, URI, DNS, TCP):
        prior, old = previous(PRIOR, a, code)
        target = code(a)
        before = compare(old, target, prior["relocations"])
        result = compare(data, target, fields)
        require(before["non_relocation_difference_offsets"] == [10, 11] and old[10:14] == bytes.fromhex("380d0000")
                and before["raw_equal_bytes"] == 215 and stable(prior["source_symbol"]) == stable(name), "prior")
        require(result["raw_equal_bytes"] == 217 and result["equal_non_relocation_bytes"] == 209
                and result["relocation_qualified"] and not result["raw_equal"], "comparison")
        destinations = dict(uri=uri, resolve=dns, connect=tcp, drop_slow=0x64DFD80, panic=0x64DF4C0, resume=0x63F0A50)
        for f in fields:
            p = f["offset"]
            va = a + p - f["addend"] + struct.unpack_from("<i", target, p)[0]
            require(va == destinations[KIND[p]], "native edge")
        for i in set(range(len(data))) - masked:
            altered = bytearray(data)
            altered[i] ^= 1
            require(not compare(bytes(altered), target, fields)["relocation_qualified"], "literal flip")
        for i in range(len(fields)):
            require(not compare(data, target, fields[:i] + fields[i+1:])["relocation_qualified"], "missing field")
        for shifted in (image[a-bias-1:spans[a]-bias-1], image[a-bias+1:spans[a]-bias+1]):
            require(not compare(data, shifted, fields)["relocation_qualified"], "shifted target")
        rows.append(dict(id=prior["id"], start=a, end=spans[a], target_body_sha256=digest(target),
                         previous_source_sha256=digest(old), prior=before, comparison=result,
                         destinations={k: hex(v) for k, v in destinations.items()}))
        print(hex(a), before["raw_equal_bytes"], "->", result["raw_equal_bytes"], "of", len(data))
    print("Rejected 627 literal flips, 36 field omissions, 6 shifted extents")
    report = dict(target_sha256=TARGET, profiles=profiles, compiler_symbol=stable(name), helpers=helpers,
                  indirect=bindings(image), relocations=[dict(f, symbol=stable(f["symbol"]), role=KIND[f["offset"]])
                                                         for f in fields], records=rows)
    return data, json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target", type=Path, help="offline Wave 20 thinlto_w2b target directory")
    parser.add_argument("archive", type=Path, help="hyper-0.14.16.crate")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for path, pin in ((PATCH, "cef3188dc8d132fdb078c35edbad164887129a3e0455a9b2ba19b5ea849e18c0"),
                      (ORDER, "1e99300a6f3c0a97083dafbb03368e8d98f84306e1b4c0c5dac92f124e73a69c"),
                      (W2B / "Cargo.lock", "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7"),
                      (W2B / "Cargo.toml", "b4b68e2e594ee88e14e7775ddcabcc2fd83d64fa45f8d6e5d47570de6b944463"),
                      (W2B / "src/main.rs", "0d08822f213a6c1e7043fc16a1088b0b0f5e9921ea8ef3966e1a004aea4c0728")):
        require(digest(path.read_bytes()) == pin, path.name + " changed")
    print(TARGET, "artifacts/node/115/hl-node")
    print(PIN, PACKAGE + ".crate")
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        hashes = {p: compile_probe(args.target.resolve(), args.archive.resolve(), out, p)
                  for p in ("early", "ordered", "late_only", "late")}
        data, report = check_objects(out, hashes)
    for name, contents in (("bodies.bin", data), ("records.json", report)):
        if args.write:
            (HERE / name).write_bytes(contents)
        require((HERE / name).read_bytes() == contents, name + " drift")
        print(digest(contents), name)


if __name__ == "__main__":
    main()
