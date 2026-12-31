"""Static RE-009 comparison for three rmp_serde serialize_field helpers whose unit-enum value type is declared in its own module.

0x2b70b60 (196 B): constant key hcm, enum HcmMode (disabled / reduceOnly / enabled, camelCase). It is the second node form
of the helper matched at 0x56764b0 by RE-009-node115-abci-rmp-hcm-mode-serialize-field. This form hoists the Ok tag
constant 0x8000000000000004 into r15. Census also finds 0x3d2fa20 (196 B, caller 0x3c148ea not
in any registered window) and 0x3d2edf0 (a third 192 B Chain-shape copy); they are not registered here.
0x56763f0 and 0x2b71080 (192 B each, two codegen units): constant key chn, enum Chain (Local / Sandbox / Testnet /
Mainnet) selected through a four-entry jump table. The table is decoded from the node and each entry must reach the string
of the matching variant.
The probe is the hcm packet workspace with HcmMode moved into pub mod hm, plus pub mod ch with Chain and four structs of six
Chain fields whose last key is chn. With either enum declared in the callers' module the helpers come out at 212 B / 228 B.
Nothing executes the node binary.
"""
import argparse
import re
import struct
import capstone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
import elf_index
from dispatch import ROOT, Target, compare, mutations, require, sha

_spec = importlib.util.spec_from_file_location(
    "writer_record", HERE.parent / "RE-009-node115-abci-state-writer-copies" / "record.py")
_writer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_writer)
functions, resolve = _writer.functions, _writer.resolve


def call_sites(target, start):
    """Direct call (e8) and tail-jump (e9) sites with a rel32 to start."""
    text = [s for s in target.sections if s["name"] == ".text"][0]
    base = text["address"]
    data = target.read(base, text["size"])
    out = []
    for m in re.finditer(b"[\xe8\xe9]", data):
        i = m.start()
        if i + 5 <= len(data) and base + i + 5 + struct.unpack_from("<i", data, i + 1)[0] == start:
            out.append(base + i)
    return out

PROBE = HERE / "probe"
TOKEN = "SerializeStruct$GT$15serialize_field17h"
UNITS = (("rmp_hcm_mode_module_serialize_field_2b70b60", 0x2B70B60, TOKEN, 196, ("disabled", "enabled", "hcm", "reduceOnly")),
         ("rmp_chain_serialize_field_2b71080", 0x2B71080, TOKEN, 192, ("Local", "Mainnet", "Sandbox", "Testnet", "chn")),
         ("rmp_chain_serialize_field_3d2edf0", 0x3D2EDF0, TOKEN, 192, ("Local", "Mainnet", "Sandbox", "Testnet", "chn")),
         ("rmp_hcm_mode_module_serialize_field_3d2fa20", 0x3D2FA20, TOKEN, 196, ("disabled", "enabled", "hcm", "reduceOnly")),
         ("rmp_chain_serialize_field_56763f0", 0x56763F0, TOKEN, 192, ("Local", "Mainnet", "Sandbox", "Testnet", "chn")))
CENSUS = dict([(0x2B70B60, ["0x2b70b60", "0x3d2fa20"]), (0x3D2FA20, ["0x2b70b60", "0x3d2fa20"]), (0x3D2EDF0, ["0x2b71080", "0x3d2edf0", "0x56763f0"]), (0x2B71080, ["0x2b71080", "0x3d2edf0", "0x56763f0"]), (0x56763F0, ["0x2b71080", "0x3d2edf0", "0x56763f0"])])
CHAIN_ORDER = ["Local", "Sandbox", "Testnet", "Mainnet"]
CALLEES = dict([("3str9write_str17h", "rmp str writer")])
KEYS = (b"hcm", b"disabled", b"reduceOnly", b"enabled", b"chn", b"Local", b"Sandbox", b"Testnet", b"Mainnet")
CONTROLS = dict([
    ("HcmMode and Chain declared in the callers module",
     [("pub mod hm {", "pub mod hm_gone {"), ("use hm::HcmMode;", "use hm_gone::HcmMode as _HmGone;\n" + chr(35)
       + "[derive(Serialize)]\n" + chr(35) + "[serde(rename_all = \"camelCase\")]\npub enum HcmMode {\n    Disabled,\n    ReduceOnly,\n    Enabled,\n}"),
      ("pub mod ch {", "pub mod ch_gone {"), ("use ch::Chain;", "use ch_gone::Chain as _ChGone;\n" + chr(35)
       + "[derive(Serialize)]\npub enum Chain {\n    Local,\n    Sandbox,\n    Testnet,\n    Mainnet,\n}")]),
    ("fifth Chain variant Devnet",
     [("    Mainnet,\n}", "    Mainnet,\n    Devnet,\n}"), ("    Enabled,\n}", "    Enabled,\n    Paused,\n}")]),
])


def jump_table(target, start, native):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(native, start))
    k = [n for n, x in enumerate(ins) if x.mnemonic == "jmp" and x.op_str == "rax"]
    require(len(k) == 1, "one indirect jump %x" % start)
    lea = ins[k[0] - 3]
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rcx, [rip"), "table lea %x" % start)
    table = lea.address + lea.size + lea.disp
    by_addr = dict((x.address, n) for n, x in enumerate(ins))
    names = []
    for e in range(len(CHAIN_ORDER)):
        rel = int.from_bytes(target.read(table + 4 * e, 4), "little", signed=True)
        dest = table + rel
        require(dest in by_addr, "table entry %d of %x" % (e, start))
        n = by_addr[dest]
        x = ins[n]
        require(x.mnemonic == "lea" and x.op_str.startswith("rsi, [rip"), "entry lea %x" % dest)
        sptr = x.address + x.size + x.disp
        length = None
        for y in ins[n + 1:]:
            if y.mnemonic == "mov" and y.op_str.startswith("edx, "):
                length = int(y.op_str.split(", ")[1], 0)
                break
        names.append(target.read(sptr, length).decode())
    print("  jump table", hex(table), names)
    require(names == CHAIN_ORDER, "jump table order %x" % start)
    return dict(table=hex(table), entries=names)


def abci_chain(target, start, windows, depth=3):
    """Walk direct callers (e8/e9) upward until each path reaches a registered window; return the paths."""
    _, ents = elf_index.unwind_index(target.data)
    starts = sorted(e["start"] for e in ents)

    def fde(a):
        import bisect
        return starts[bisect.bisect_right(starts, a) - 1]

    def owner(a):
        return [(w["id"], w.get("component")) for w in windows if w["start"] <= a < w["end"]]

    paths, frontier = [], [[start]]
    for _ in range(depth):
        nxt = []
        for path in frontier:
            for site in call_sites(target, path[-1]):
                hit = owner(site)
                if hit:
                    paths.append(dict(path=[hex(x) for x in path], site=hex(site), windows=hit))
                else:
                    nxt.append(path + [fde(site)])
        frontier = nxt
    require(paths and all(c == "abci" for p in paths for _, c in p["windows"]), "caller chain %x" % start)
    require(not frontier, "unresolved caller paths %x" % start)
    return paths


def build(out, probe=PROBE):
    target = out / "target"
    env = dict(os.environ, RUSTFLAGS="-Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--manifest-path", str(probe / "Cargo.toml")],
                   cwd=ROOT, env=env, check=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j8", "--manifest-path",
                    str(probe / "Cargo.toml"), "--target-dir", str(target)], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("app-*.rcgu.o"))


def bind(target, start, native, fields, expect):
    rows = resolve(target, start, native, fields)
    for row in rows:
        dest = int(row["destination"], 16)
        role = [v for k, v in CALLEES.items() if k in row["source_symbol"]]
        if role:
            require(len(role) == 1 and len(target.body(dest)) > 0, row)
            row["callee"] = role[0]
            row["callee_body_bytes"] = len(target.body(dest))
            continue
        if row["source_symbol"].startswith(".rodata._ZN") and "serialize_field" in row["source_symbol"]:
            row["jump_table"] = True
            continue
        key = [k for k in KEYS if target.read(dest, len(k)) == k and k.decode() in expect]
        require(len(key) == 1, row)
        row["rodata"] = key[0].decode()
    require(sorted(set(r["callee"] for r in rows if "callee" in r)) == sorted(CALLEES.values()), "callees")
    return rows


def census(target, body, relocs):
    _, ents = elf_index.unwind_index(target.data)
    return [hex(e["start"]) for e in ents if len(target.body(e["start"])) == len(body)
            and compare(body, target.body(e["start"]), relocs)["relocation_qualified"]]


def rmp_only(found):
    return [f for f in found if any("write_str" in ref for _, ref in f[2]) and not any("write_uint" in ref or "write_f64" in ref for _, ref in f[2])]


def controls(out, native):
    rows = []
    for n, (label, pairs) in enumerate(CONTROLS.items()):
        probe = out / ("control%d" % n)
        shutil.copytree(PROBE, probe, ignore=shutil.ignore_patterns("target"), dirs_exist_ok=True)
        text = (PROBE / "app/src/main.rs").read_text()
        for o, r in pairs:
            require(o in text, label)
            text = text.replace(o, r)
        (probe / "app/src/main.rs").write_text(text)
        found = rmp_only(functions(build(probe, probe), UNITS[0][2]))
        sizes = sorted(len(b) for _, b, _ in found)
        require(sizes, "control built no rmp serializer: " + label)
        qual = any(len(b) == len(n) and compare(b, n, [r for r, _ in f])["relocation_qualified"]
                   for _, b, f in found for n in native)
        print("control", label, sizes, "relocation_qualified", qual)
        require(not qual, label)
        rows.append(dict(control=label, body_bytes=sizes, relocation_qualified=qual))
    return rows


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    paths = build(out / "main")
    records, blob, cens = [], b"", {}
    for role, start, token, size, expect in UNITS:
        (name, body, fields), = [f for f in rmp_only(functions(paths, token)) if len(f[1]) == size]
        native = target.body(start)
        relocs = [r for r, _ in fields]
        require(len(native) == len(body), "size %x" % start)
        comparison = compare(body, native, relocs)
        require(comparison["relocation_qualified"], "not qualified %x" % start)
        mutations(target, start, body, native, relocs)
        print(hex(start), role, name, len(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        links = bind(target, start, native, fields, expect)
        for row in links:
            print("  link", row["offset"], row["source_symbol"], row["destination"])
        sites = [hex(s) for s in call_sites(target, start)]
        windows = byte_progress.load_registry(ROOT)["windows"]
        inside = [[w["id"] for w in windows if w["start"] <= int(x, 16) < w["end"]] for x in sites]
        print("  call sites", list(zip(sites, inside)))
        cens[role] = census(target, body, relocs)
        print("  census", len(body), cens[role])
        require(cens[role] == CENSUS[start], "census %x" % start)
        require(sorted(set(l["rodata"] for l in links if "rodata" in l)) == sorted(expect), "strings %x" % start)
        table = jump_table(target, start, native) if "chn" in expect else None
        tabs = [l["destination"] for l in links if l.get("jump_table")]
        require(tabs == ([table["table"]] if table else []), "jump table relocation %x" % start)
        comp = dict((w["id"], w.get("component")) for w in windows)
        owners = abci_chain(target, start, windows)
        print("  caller chain", [(p["path"], p["site"], [i for i, _ in p["windows"]]) for p in owners])
        records.append(dict(role=role, symbol=name, start=start, end=start + len(native),
                            target_body_sha256=sha(native), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
                            call_sites=sites, caller_windows=inside, caller_chain=owners, jump_table=table))
        blob += body
    result = dict(target_sha256=sha(target.data), records=records, census=cens,
                  controls=controls(out, [target.body(u[1]) for u in UNITS]))
    for fname, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
