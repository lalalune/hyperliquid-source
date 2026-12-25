"""Extract the real checked::SignedTransaction hash accessor and five constructors."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
VARIANTS = ("Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702")


def require(ok, explanation):
    if not ok:
        raise ValueError(explanation)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def one(seq):
    x, = seq
    return x


def constructor(ir, tag):
    fragment = ir.split(f"define internal void @_ZN8tx_probe6fresh{tag}17h", 1)[1].split("\n}", 1)[0]
    require("sret([336 x i8])" in fragment and f"store i128 {tag}, ptr %_0" in fragment, "tag")
    signature = int(one(re.findall(r"ptr %_3\.sroa\.0, i64 (\d+)\n", fragment)))
    offsets = [int(x) for x in re.findall(r"getelementptr .*?ptr %_0, i64 (\d+)", fragment)]
    require(offsets == [16, 16+signature+72+32] and "%signature, i64 72, i1 false" in fragment,
            "signed data layout")
    require(re.search(r"(%[^ ]+) = getelementptr .+ptr %_0, i64 "+str(offsets[1])+
                      r"\n  store i32 3, ptr \1,", fragment), "fresh state")
    return dict(tag=tag, variant=VARIANTS[tag], signed_offset=offsets[0], signature=signature,
                cache=offsets[1]-32, state=offsets[1], fresh=3)


def extract(elf, ir):
    names = [s.name for s in elf.iter_sections()]

    def payload(name):
        return elf.get_section_by_name(name).data()

    def refs(name):
        rels = elf.get_section_by_name(".rela"+name)
        syms = elf.get_section(rels["sh_link"])
        out = []
        for r in rels.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            dest = sym.name or names[sym["st_shndx"]]
            out.append((r["r_offset"], r["r_info_type"], dest, r["r_addend"]))
        return sorted(out)

    def function(name):
        b = payload(name)
        symbol = one(s for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and names[s["st_shndx"]] == name)
        require(symbol["st_size"] == len(b) and symbol["st_value"] == 0, "complete function")
        fields = refs(name)
        require(all(add == -4 and b[i:i+4] == bytes(4) for i, _, _, add in fields), "text RELA")
        return dict(raw=b.hex(), fields=[[i, k] for i, k, _, _ in fields])

    lookup = one(n for n in names if n.startswith(".data.rel.ro.") and "6LOOKUP17h" in n)
    root = one(n for n in names if n.startswith(".text.") and "EthereumTxEnvelope" in n)
    require(refs(lookup) == [(0, 1, root, 0), (8, 1, root, 0)], "tx_hash/hash alias")
    (_, _, table, _), *calls = refs(root)
    entries = refs(table)
    require(payload(table) == bytes(20) and len(entries) == len(calls) == 5, "dispatch entries")
    result = dict(root=function(root), alias_count=2, arms=[])
    for tag, (off, kind, target, add) in enumerate(entries):
        require(off == tag*4 and target == root and kind == 2, "table PC32")
        row = constructor(ir, tag)
        begin = add-off
        # The legacy miss branches out of line. The four other arms call inline.
        first = payload(root)[begin:]
        require(first[:3] == b"\x48\x8d\x87" and struct.unpack_from("<i", first, 3)[0] == row["cache"],
                "constructor vs. reader")
        if tag == 0:
            require(first[15:17] == b"\x0f\x85", "legacy miss")
            begin += 21+struct.unpack_from("<i", first, 17)[0]
        pos, _, init, _ = min(c for c in calls if c[0] > begin)
        require("OnceLock" in init, "initializer")
        (_, _, vt, _), _, (_, _, once, _) = refs(init)
        require("futex" in once and "Once4call" in once, "runtime")
        methods = refs(vt)
        require([(i, k, a) for i, k, _, a in methods] == [(24, 1, 0), (32, 1, 0)], "vtable")
        callbacks = [name for _, _, name, _ in methods]
        require("FnOnce" in callbacks[0] and "call_once_force" in callbacks[1], "callbacks")
        callee = one({refs(fn)[0][2] for fn in callbacks})
        require("tx_hash_with_type" in callee, "typed hash")
        if tag:
            targets = [s for _, _, s, _ in refs(callee) if "TxEip" in s]
            require(len(targets) == 3 and all("Tx"+row["variant"]+"$" in s for s in targets),
                    "typed hash field symbols")
            row["typed_probe_length"] = len(payload(callee))
        else:
            require("TxLegacy" in callee, "legacy target")
        require(function(callbacks[0]) == function(callbacks[1]), "callback pair")
        result["arms"].append(dict(row, label=add-off, call_field=pos, init=function(init),
                                   vtable=payload(vt).hex(), callback=function(callbacks[0])))
    require(len({x["call_field"] for x in result["arms"]}) == 5, "distinct initializers")
    return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("directory", type=Path)
    ap.add_argument("--record", action="store_true")
    args = ap.parse_args()
    with (args.directory/"tx_probe.o").open("rb") as f:
        model = extract(ELFFile(f), (args.directory/"tx_probe.ll").read_text())
    doc = (json.dumps(model, indent=2)+"\n").encode()
    path = HERE/"object.json"
    if args.record:
        path.write_bytes(doc)
    require(doc == path.read_bytes(), "stale compiler inputs")
    print("PASS SignedTransaction tx_hash/hash alias, 5 fresh constructors, 5 initializers, 10 methods")
    print("object.json", sha(doc))
