"""Recover complete URL inputs from the 27 previously placed URL bodies."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-decoder-literal-rodata")))
import literals as lit

prior = SimpleNamespace(**runpy.run_path(str(HERE.with_name("RE-002-node115-url-source-link") / "rebuild.py")))
require = lit.require


def compare(out):
    env = prior.load(out)
    report = json.loads(prior.db.checked(prior.PACKET / "linked-comparison.json",
        "03d28c7bd4283bbf7e45dd67cebe65bc2d25c17bc9ca34875d2659318e88b9ac"))
    require(report["target_sha256"] == lit.scan.SHA256 == prior.db.prior.TARGET, "target")
    linked = prior.db.checked(prior.PACKET / "linked-code.bin", report["code_sha256"])
    reg = lit.bp.load_registry(lit.ROOT, "research/byte-windows.json")
    entries = {r["start"]: r for r in reg["windows"] if r["target"] == "node115"}
    selected = {(x["unit"], i) for x in report["literals"] for i in x["sections"]}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    sites = defaultdict(list)
    for row in report["records"]:
        f, end = row["start"], row["end"]
        item = entries[f]
        raw = env.text[f-env.base:end-env.base]
        require((item["component"], item.get("dependency"), item["end"]) ==
                ("foundation", "vendored-crates", end) and
                lit.digest(raw) == row["sha256"] == item["target_body_sha256"] and
                raw == linked[row["offset"]:row["offset"]+len(raw)], "registered code")
        _, _, unit, sec = env.rows[f]
        obj = env.objects[unit]
        code = obj.data(sec)
        require(lit.digest(code) == row["unlinked_sha256"], "input code")
        build, = row["builds"]
        fields = []
        rip = {i.address-f+i.disp_offset: i for i in cs.disasm(raw, f)
               if i.disp_size == 4 and i.disp_offset+4 == i.size and i.mnemonic == "lea" and
               i.operands[1].type == capstone.x86.X86_OP_MEM and
               i.operands[1].mem.base == capstone.x86.X86_REG_RIP}
        for (pos, kind, (sym, _, j, value), add), old in zip(
                obj.relocations(sec), build["fields"], strict=True):
            dest = old[3]
            require(old == [pos, kind, prior.symbol(sym or obj.names[j]), dest, add], "field")
            fields.append((pos, dest, add))
            if kind != 2:
                continue
            u, k, off = prior.resolve(env, unit, sym, j, value)
            if (u, k) not in selected:
                continue
            i = rip[pos]
            addr = i.address + i.size + i.disp
            require(off == 0 and add == -4 and dest == addr and code[pos:pos+4] == bytes(4),
                    "section start")
            sites[u, k].append(dict(consumer=hex(f), instruction=hex(i.address), raw=i.bytes.hex(),
                                    field=pos, addend=add, input_sha256=row["unlinked_sha256"],
                                    address=hex(addr)))
        require(prior.db.prior.apply_pc32(code, f, fields) == raw, "code placement")

    require(selected - sites.keys() == {("url-1", 85)}, "unreferenced section")
    results = {}
    for (unit, k), refs in sorted(sites.items()):
        obj = env.objects[unit]
        body = obj.data(k)
        n = len(body)
        a, = {int(r["address"], 16) for r in refs}
        h = obj.sec[k]
        require(obj.names[k].startswith(".rodata.") and h[1:3] == (1, 2) and h[5] == n > 0
                and a % h[8] == 0 and k not in obj.rels, "unmerged PROGBITS")
        off = a-env.rb
        require(0 < off < len(env.ro)-n and body == env.ro[off:off+n], "target")
        for delta in (-1, 1):
            require(body != env.ro[off+delta:off+delta+n], "shift")
        for pos in {0, n//2, n-1}:
            bad = bytearray(body)
            bad[pos] ^= 1
            require(lit.bp.compare_data(bad, body, [], {}, a)["raw_difference_offsets"] ==
                    [pos], "mutation")
        require(a not in results, "duplicate")
        record = dict(va=hex(a), size=n, build=unit, section=k, name=obj.names[k],
                      component="foundation", dependency="vendored-crates",
                      consumer=refs[0]["consumer"], op="lea", references=refs)
        results[a] = record, body
        print(hex(a), n, unit, k, "LEAs", len(refs), refs[0]["instruction"], body[:32])
    require(results[0x93fda3][1] == b"".join(b"%%%02X" % x for x in range(256)), "percent table")
    require(results[0x950432][1] == results[0x950800][1] == b":" and
            len(results[0x950800][0]["references"]) == 22, "colon replicas")
    print("PC32 references", sum(map(len, sites.values())), "consumers",
          len({x["consumer"] for refs in sites.values() for x in refs}))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    lit.BUILDS = ["percent_encoding-0", "url-1", "url-2"]
    lit.SOURCE = (HERE / "compiled.bin").relative_to(lit.ROOT).as_posix()
    lit.REPORT = (HERE / "records.json").relative_to(lit.ROOT).as_posix()
    lit.register(compare(args.out), args.register, family="url-literal")


if __name__ == "__main__":
    main()
