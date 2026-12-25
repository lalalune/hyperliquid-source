"""Check unmerged literals and the ten Display arms of the URL text build."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import sys
from types import SimpleNamespace

import capstone

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.with_name("RE-001-node115-" + family + "-rodata"))
                for family in ("decoder-literal", "reader-variant")]
import literals as lit
import variants

t = variants.tables
p = SimpleNamespace(**runpy.run_path(str(HERE.with_name("RE-002-node115-url-text-link") / "rebuild.py")))
require = t.require
DISPLAY = 0x5d0a2e0
SWITCH = 0x950354


def compare(out):
    doc = json.loads(p.db.checked(p.HERE / "linked-comparison.json",
        "688ddfc0e1f40c990113c06f07989764b543db9f5aaf36acff0ea0c20c632f24"))
    require(doc["target_sha256"] == t.scan.SHA256 == p.db.prior.TARGET, "target")
    env = p.url.load(out / "expanded")
    sections = p.positions(env)
    reg = t.bp.load_registry(t.ROOT, "research/byte-windows.json")
    entries = {r["start"]: r for r in reg["windows"] if r["target"] == "node115"}
    sites = defaultdict(list)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    for row in doc["records"]:
        f = row["start"]
        unit, i = sections[f]
        obj = env.objects[unit]
        code = obj.data(i)
        item = entries[f]
        raw = env.text[f-env.base:f-env.base+len(code)]
        build, = row["builds"]
        require((unit, i) == (build["unit"], build["section_index"]) and
                t.digest(code) == row["unlinked_sha256"] and
                t.digest(raw) == item["target_body_sha256"] == row["sha256"] and
                item["end"] == f+len(code) == row.get("end", f+row.get("length", 0)) and
                item["component"] == "foundation" and
                item["dependency"] == row["dependency"], "consumer")
        fields = []
        insns = {x.address-f+x.disp_offset: x for x in cs.disasm(raw, f)
                 if x.mnemonic == "lea" and x.disp_size == 4 and
                 x.disp_offset+4 == x.size and x.operands[1].mem.base == capstone.x86.X86_REG_RIP}
        for (pos, kind, (_, _, sec, base), add), old in zip(
                obj.relocations(i), build["fields"], strict=True):
            require((pos, kind, add) == (old[0], old[1], old[4]), "code relocation")
            fields.append((pos, old[3], add))
            if kind != 2 or not sec or not obj.names[sec].startswith(".rodata."):
                continue
            if obj.sec[sec][2] != 2 or sec in obj.rels:
                continue
            x = insns[pos]
            a = x.address + x.size + x.disp
            require(base == 0 and add == -4 and a == old[3] and
                    code[pos:pos+4] == bytes(4), "local PC32")
            sites[unit, sec].append(dict(consumer=hex(f), field=pos, va=hex(a),
                instruction=hex(x.address), raw=x.bytes.hex(), input_sha256=t.digest(code),
                dependency=item["dependency"]))
        require(p.db.prior.apply_pc32(code, f, fields) == raw, "prior placements")

    results = {}
    for (unit, sec), refs in sorted(sites.items()):
        obj = env.objects[unit]
        body = obj.data(sec)
        n = len(body)
        a, = {int(r["va"], 16) for r in refs}
        dep, = {r["dependency"] for r in refs}
        h = obj.sec[sec]
        require(h[1] == 1 and h[5] == n > 0 and a % h[8] == 0 and a not in results, "section")
        pos = a-env.rb
        require(0 < pos < len(env.ro)-n and env.ro[pos:pos+n] == body, "literal")
        for shift in (-1, 1):
            require(env.ro[pos+shift:pos+shift+n] != body, "shift")
        for j in (0, n//2, n-1):
            bad = bytearray(body)
            bad[j] ^= 1
            require(t.bp.compare_data(bad, body, [], {}, a)["raw_difference_offsets"] == [j],
                    "bit flip")
        record = dict(va=hex(a), build=unit, section=sec, name=obj.names[sec], size=n,
                      component="foundation", dependency=dep, consumer=refs[0]["consumer"],
                      op="lea", references=refs)
        results[a] = record, body
        print(hex(a), n, dep, unit, sec, "LEAs", [r["instruction"] for r in refs])
    require(len(results) == 19 and sum(len(b) for _, b in results.values()) == 683 and
            results[0x950423][1] == b"Error", "unmerged inputs")

    lengths = struct.unpack("<10Q", results[0x94ff70][1])
    obj = env.objects["url-0"]
    labels = []
    for index, (pos, kind, (_, _, sec, base), add) in enumerate(obj.relocations(65)):
        name = obj.data(sec)
        require((pos, kind, base, add) == (4*index, 2, 0, pos) and len(name) == lengths[index],
                "Debug name length")
        labels.append(name)
    require(len(labels) == 10, "Debug inputs")
    t.BUILDS = ["expanded"]
    switch = t.compare(out, False if (HERE / "records.json").exists() else True)[SWITCH]
    row, body = switch
    bases, local = variants.offsets(row, body)
    require(bases == [0] and len(set(local)) == len(local) == 10 and
            row["consumer"] == hex(DISPLAY), "Display dispatch")
    for index, offset in enumerate(local):
        at = DISPLAY + offset
        arm = env.text[at-env.base:at-env.base+25]
        require(arm[:14].hex() == "488b3e488b4608488b4018488d35" and
                arm[18] == 0xba and arm[23:] == b"\xff\xe0", "arm shape")
        dest = at + 18 + struct.unpack_from("<i", arm, 14)[0]
        record, msg = results[dest]
        ref, = record["references"]
        require(ref["instruction"] == hex(at+11) and ref["input_sha256"] == row["input_sha256"]
                and len(msg) == struct.unpack_from("<I", arm, 19)[0], "arm literal")
        print(index, labels[index].decode(), hex(at), hex(dest), msg.decode())
    return results, {SWITCH: switch}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--switch", action="store_true")
    args = parser.parse_args()
    t.SOURCE = (HERE / "linked.bin").relative_to(t.ROOT).as_posix()
    t.REPORT = (HERE / "records.json").relative_to(t.ROOT).as_posix()
    results, switches = compare(args.out)
    if args.switch:
        t.register(switches, args.register, family="url-display")
        t.objdump_check.HERE = HERE
        t.objdump_check.main()
    else:
        lit.BUILDS = ["url-0", "url-1", "url-3"]
        lit.SOURCE = (HERE / "compiled.bin").relative_to(lit.ROOT).as_posix()
        lit.REPORT = (HERE / "literals.json").relative_to(lit.ROOT).as_posix()
        lit.register(results, args.register, family="url-diagnostics")


if __name__ == "__main__":
    main()
