"""Check the 0x1968f20 probe using the unchanged Storage comparator and linked-ELF reader."""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PREVIOUS = Path("research/work-items/RE-009-i3910-decode-reference")
sys.path.insert(0, str(PREVIOUS))
import check as prior  # noqa: E402

BASELINE = PREVIOUS.parent / "RE-009-i3910-storage-integration" / "baseline"
require = prior.require
uc = prior.refs.uc
EXPECTED = 171


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def key(field):
    return tuple(field[name] for name in ("offset", "kind", "delta", "to"))


def compare(target, before, rows):
    main = prior.root(rows)
    require(before["sha256"] == main["sha256"], "parent instructions")
    children = {(c["start"], c["symbol"]): c for c in rows[1:]}
    require(len(children) == len(rows) - 1, "duplicate children")
    table = ["offset\tcallee\tprevious\tprevious_bytes\tcurrent\tcurrent_bytes\tnode_bytes\tchild_fields"]
    for a, b in zip(before["fields"], main["fields"], strict=True):
        require(key(a) == key(b), "field identity")
        if a["class"] in prior.SAME:
            require(a["class"] == b["class"], "lost earlier success")
            continue
        address = int(a["to"], 16)
        size = target.elf.fdes[address]["end"] - address
        c = children.get((b["to"], b["compiled"]["function"]))
        if b["class"] in ("code", "callees"):
            require(c and c["sha256"] == b["compiled"]["sha256"], "missing or different child")
        score = f'{prior.score(c)}/{len(c["fields"])}' if c else "-"
        table.append("\t".join(map(str, [
            hex(a["offset"]), a["to"], a["class"], a["compiled"]["size"],
            b["class"], b["compiled"]["size"], size, score,
        ])))
    require(len(table) == 10, "expected nine disputed calls")
    return "\n".join(table) + "\n"


def compare_children(target, rows):
    prior_children = read(PREVIOUS / "records.json")[1:]
    now = {row["start"]: row for row in rows[1:]}
    retained = 0
    gains = []
    for a in prior_children:
        prior.verify.check(target, a)
        b = now[a["start"]]
        require(a["sha256"] == b["sha256"], "changed child code outside operands")
        for x, y in zip(a["fields"], b["fields"], strict=True):
            require(key(x) == key(y), "child field identity")
            if x["class"] in prior.SAME:
                require(x["class"] == y["class"], "lost earlier child success")
                retained += 1
            elif y["class"] in prior.SAME:
                gains.append((a["start"], x["offset"]))
    require(retained == 48 and gains == [("0x18a86d0", 8)], "child comparison")
    print("PASS seven earlier children preserved 48 successful field classes, gained 0x18a86d0+8")


def controls(target, main, link, body, raw):
    def reject(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return
        raise ValueError("damaged evidence accepted")

    # Force the reference checker to revisit each target operand, even for repeated calls.
    for i, f in enumerate(main["fields"]):
        trial = dict(main, fields=list(main["fields"]))
        trial["fields"][i] = dict(f, to="invalid")
        reject(prior.verify.check, target, trial)
        changed = bytearray(raw)
        changed[f["offset"]] ^= 1
        reject(prior.check_link, dict(link, function_sha256=prior.digest(changed)), body, changed, main)
        if "function" in f["compiled"]:
            trial = dict(main, fields=list(main["fields"]))
            damaged = dict(f)
            if f["class"] in prior.SAME:
                damaged["compiled"] = dict(f["compiled"], sha256="0" * 64)
            else:
                damaged["class"] = "code"
            trial["fields"][i] = damaged
            reject(prior.verify.check, target, trial)
    changed = bytearray(raw)
    changed[0] ^= 1
    reject(prior.check_link, dict(link, function_sha256=prior.digest(changed)), body, changed, main)
    n = sum("function" in f["compiled"] for f in main["fields"])
    print(f"PASS 172 bad node destinations, 172 changed linked operands, {n} bad callee claims, 1 changed instruction")


def visitor(target, main, meta, linked, release=None):
    """Keep the actual destination of the last disputed call, including its live operands."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    off = 0x670
    field = next(x for x in main["fields"] if x["offset"] == off)
    ref = field["compiled"]
    rel = next(x for x in meta["relocations"] if x["offset"] == off)
    require(field["to"] == "0x183e710" and field["kind"] == 4 and linked[off-1] == 0xe8,
            "byte visitor call")
    address = int(meta["start"], 16) + off + 4 + int.from_bytes(linked[off:off + 4], "little", signed=True)
    if release:
        image = uc.Image((release / "decode-reference").read_bytes())
        body = image.body(address, ref["size"])
    else:
        body = (HERE / "visitor.bin").read_bytes()
    require(len(body) == ref["size"] and prior.digest(body) == rel["linked_function_sha256"],
            "different linked visitor")
    zeros = [(i, 4) for i in ref["fields"]]
    require(prior.digest(prior.refs.raw_equal.closure.masked(body, zeros)) == ref["sha256"],
            "different compiler visitor")
    node_va = int(field["to"], 16)
    length = target.elf.fdes[node_va]["end"] - node_va
    rows = ["image\tstart\tbytes\tsha256\tcall_operands"]
    for name, start, code in [("node115", node_va, target.read(node_va, length)),
                              ("linked", address, body)]:
        insns = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, start))
        require(sum(i.size for i in insns) == len(code), "visitor disassembly")
        calls = [i.address - start + 1 for i in insns if i.size == 5 and i.bytes[0] == 0xe8]
        if name == "linked":
            require(set(calls) <= set(ref["fields"]), "direct visitor call outside relocation fields")
        rows.append("\t".join([name, hex(start), str(len(code)), prior.digest(code), ",".join(map(hex, calls))]))
    return body, "\n".join(rows) + "\n"


def extract_unwind(release, meta, row):
    data = (release / "deps" / meta["object"]["file"]).read_bytes()
    elf = (release / "decode-reference").read_bytes()
    require(prior.digest(data) == meta["object"]["object_sha256"], "wrong ET_REL")
    require(prior.digest(elf) == meta["elf_sha256"], "wrong ELF")
    obj = uc.Object(data)
    (sec, start), = ((s, o) for names, s, o, n in obj.functions()
                     if n == prior.N and row["symbol"] in map(prior.refs.plain, names))
    image = uc.Image(elf)
    va = int(meta["start"], 16)
    return {"object_sha256": prior.digest(data), "elf_sha256": prior.digest(elf),
            "object": fields(obj.frame(sec, start)), "linked": fields(image.frame(va))}


def fields(frame):
    return {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in uc.FIELDS}


def check_unwind(proof, meta, want):
    require(proof["object_sha256"] == meta["object"]["object_sha256"], "ET_REL identity")
    require(proof["elf_sha256"] == meta["elf_sha256"], "ELF identity")
    target = json.loads(json.dumps(fields(want)))
    proof = json.loads(json.dumps(proof))
    for key in ["object", "linked"]:
        require(not uc.differences(proof[key], target), f"{key} unwind differs")
    for key in ["cfa", "lsda", "cie", "personality"]:
        wrong = dict(proof["object"], **{key: None})
        require(uc.differences(wrong, target) == [key], "damaged frame accepted")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--built", type=Path, help="Linux x86_64 release directory with decode-reference and deps/")
    cli.add_argument("--write", action="store_true", help="record a fresh build")
    args = cli.parse_args()
    require(args.built or not args.write, "need fresh linked ELF")
    target = prior.refs.Target()
    require(prior.digest(target.elf.data) == prior.SHA, "node #115 digest")
    first = prior.root(read(BASELINE / "records.json"))
    # Pin this field inventory only. Other Storage windows may advance independently.
    require(prior.digest(json.dumps(first, sort_keys=True).encode())
            == "8773fb52a76174d6a5425f6f30fa5f66e831dbfaa90a4f2ab7dcc0e2dc59d83d",
            "archive reader baseline")
    disputed = "\n".join(x for x in (BASELINE / "differences.tsv").read_text(encoding="utf-8").splitlines()
                          if x.startswith("0x1968f20\t"))
    require(prior.digest(disputed.encode()) == "13d87adbe21a8d671e7ed7024cd87bc356542a24e2c327f4ce1397863d593836",
            "27-call inventory changed")
    before = prior.root(read(PREVIOUS / "records.json"))
    for row, wanted in [(first, 145), (before, 163)]:
        prior.verify.check(target, row)
        require(prior.score(row) == wanted, "history drift")
    if args.built:
        rows = prior.build_rows(args.built, target, first)
        for row in rows:
            row["harness"] = HERE.name
        meta, body, raw = prior.linked(args.built, prior.root(rows))
    else:
        rows = read(HERE / "records.json")
        meta = read(HERE / "link.json")
        body = (HERE / "object.bin").read_bytes()
        raw = (HERE / "linked.bin").read_bytes()
    main = prior.root(rows)
    for row in rows:
        prior.verify.check(target, row)
    require(len(main["fields"]) == 172 and prior.score(main) == EXPECTED, "parent score")
    require(body == (PREVIOUS / "object.bin").read_bytes(), "prior ET_REL instructions")
    prior.check_link(meta, body, raw, main)
    unwind = extract_unwind(args.built, meta, main) if args.built else read(HERE / "unwind.json")
    want = target.elf.frame(prior.A)
    check_unwind(unwind, meta, want)
    print(f'PASS object and ELF unwind, FDE {want["fde"]:#x} {16 + len(want["cfa"])} B, '
          f'CIE {want["cie_va"]:#x} {len(want["cie"])} B, LSDA {want["lsda_va"]:#x} '
          f'{len(want["lsda"])} parsed bytes, {len(want["sites"])} call-site entries, {want["personality"]}')
    print("PASS four damaged unwind controls")
    vbody, vtable = visitor(target, main, meta, raw, args.built)
    print(f"PASS actual linked visitor at +0x670, {len(vbody)} B")
    compare_children(target, rows)
    delta = compare(target, before, rows)
    history = prior.discrepancies(target, first, rows)
    print(f"PASS #115 {prior.SHA}")
    print("PASS", prior.verify.summary([main]))
    print(f"PASS 145 to 163 to {EXPECTED}, zero earlier successes lost")
    print("PASS parent 11567 nonfield bytes, 172 linked operands (54 PC32, 69 PLT32, 49 GOT)")
    print(f'ELF {meta["elf_sha256"]}, reader {meta["function_sha256"]}')
    for c in rows[1:]:
        print(f'{c["start"]} {c["bytes"]} B child {prior.score(c)}/{len(c["fields"])}')
    controls(target, main, meta, body, raw)
    if args.write:
        (HERE / "records.json").write_text(json.dumps(rows, indent=2)+"\n", encoding="utf-8")
        (HERE / "unwind.json").write_text(json.dumps(unwind, indent=2)+"\n", encoding="utf-8")
        (HERE / "link.json").write_text(json.dumps(meta, indent=2)+"\n", encoding="utf-8")
        (HERE / "object.bin").write_bytes(body)
        (HERE / "linked.bin").write_bytes(raw)
        (HERE / "visitor.bin").write_bytes(vbody)
        (HERE / "visitor.tsv").write_text(vtable, encoding="utf-8")
        (HERE / "delta.tsv").write_text(delta, encoding="utf-8")
        (HERE / "history.tsv").write_text(history, encoding="utf-8")
    require((HERE / "delta.tsv").read_text(encoding="utf-8") == delta, "nine-call comparison")
    require((HERE / "history.tsv").read_text(encoding="utf-8") == history, "27-call comparison")
    if not args.built:
        require((HERE / "visitor.tsv").read_text(encoding="utf-8") == vtable, "visitor call offsets")


if __name__ == "__main__":
    main()
