"""RE-008 #3928. Resolve the Result drop calls in ValidatorL1VoteTracker::deserialize."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
BASE = ITEMS / "RE-008-alt-state-type-decoders"
vis = runpy.run_path(str(ITEMS / "RE-008-alt-state-decoders/census.py"))
lib = runpy.run_path(str(ITEMS / "RE-008-staking-row208-3bcbc80/census.py"))
check, sha, place = (lib[k] for k in ("check", "sha", "place"))
A, CALLER = 0x3009d40, 0x30bf1b0
TABLE, ERROR, RING, FREE, TREE, RESUME = 0x656824, 0x3025e80, 0x458d960, 0x64df4a0, 0x393e830, 0x63f0a50
PLAN = [TABLE, ERROR, RING, FREE, TREE, FREE, RESUME]


def fields(obj, fn):
    return [dict(offset=o, kind=k, width=4, symbol=s.name or obj.sections[s["st_shndx"]].name, addend=a)
            for o,k,s,a in fn[2]]


ALLOC = ITEMS / "RE-008-staking-pending-step-3d6b810/allocator.rs"


def build(root):
    deps = root/"x86_64-unknown-linux-gnu/release/deps"
    lib["FLAGS"][6] = "-Ccodegen-units=2"
    lib["FLAGS"][10:] = ["-L", "dependency="+str(root/"release/deps"),
                        "-L", "dependency="+str(deps)]
    for crate in ("alt_state_decode", "rmp_serde"):
        archive, = deps.glob(f"lib{crate}-*.rlib")
        lib["FLAGS"].extend(["--extern", crate+"="+str(archive)])
    lib["FLAGS"].extend(["--cfg","by_ref","-Csymbol-mangling-version=v0","-Cllvm-args=-inline-threshold=200"])
    source = ALLOC.read_text() + (HERE/"probe.rs").read_text()
    funcs = lib["build"](source, lib["THIN"])
    fn, = [fn for name, group in funcs.items() if "ValidatorL1VoteTracker" in name
           and "drop_in_place" in name and "Result" in name for fn in group]
    return funcs, fn, sha(source.encode())


def read(root, t, node, frames):
    path, = (root/"x86_64-unknown-linux-gnu/release/deps").glob(
        "*.alt_state_decode-*-cgu.00.rcgu.o.rcgu.o")
    obj = vis["Obj"](path)
    caller, = [fn for fn in obj.funcs if len(fn[1]) == 8184 and "ValidatorL1VoteTracker" in fn[0]]
    fn, = [fn for fn in obj.funcs if "ValidatorL1VoteTracker" in fn[0] and "drop_in_place" in fn[0]
           and "Result" in fn[0] and "9rmp_serde6decode5Error" in fn[0]]
    text = caller[1]
    refs = fields(obj, caller)
    check(t.fde[CALLER]-CALLER == len(text) and not vis["operand_check"](t,obj,caller,CALLER)[1], "caller")
    published, = [r for r in json.loads((BASE/"census.json").read_text())["windows"] if r["start"] == CALLER]
    check(sha(text) == published["body_sha256"], "registered caller")
    check(vis["byte_progress"].compare(text,t.read(CALLER,len(text)),refs)["relocation_qualified"], "caller bytes")
    calls = [CALLER+r["offset"]-1 for r in refs if r["symbol"].removeprefix(".text.") == fn[0]]
    check(calls == [0x30c1033,0x30c1070,0x30c1087], "three references")
    for site in calls:
        check(t.read(site,5) == b"\xe8"+struct.pack("<i", A-site-5), "direct edge")
    control = fields(obj,fn)
    bad = place(fn[1], A, 275, control, PLAN)
    target = node.read(A,275)
    diff = [i for i,(a,b) in enumerate(zip(bad,target)) if a != b]
    check(diff == [66,67] and bad[65:69] == bytes.fromhex("488b7f10"), "control")
    value = dict(raw=fn[1].hex(), symbol=fn[0], relocations=control, differences=diff)
    funcs, built, digest = build(root)
    elf, tab, sym, sec = built
    raw, name = sec.data(), sym.name
    # v0 names end with distinct instantiating crate/backreference suffixes.
    check("EEC" in name and "EEB" in fn[0] and
          name.rsplit("EEC",1)[0] == fn[0].rsplit("EEB",1)[0], "same Result type")
    rows = lib["fields"](built)
    kinds = [2,4,4,9,4,9,4]
    symbols = [".rodata."+name, "3std2io5error5Error", "VecDeque", "_rjem_sdallocx",
               "IntoIter", "_rjem_sdallocx", "_Unwind_Resume"]
    for r,k,s,d in zip(rows,kinds,symbols,PLAN,strict=True):
        i = r["offset"]
        check(r["kind"] == k and r["addend"] == -4 and s in r["symbol"] and raw[i:i+4] == bytes(4), "RELA")
        check(raw[i-1] == (0xe9 if d == ERROR else 0xe8) if k == 4 else
              raw[i-2:i] in (b"\xff\x15",b"\xff\x25") if k == 9 else raw[i-3:i] == b"\x48\x8d\x0d", "dispatch")
        if d in (RING,TREE):
            check(all(x in r["symbol"] for x in ("ValidatorL1VoteAction","ActionTracker","4drop")), "map type")
        r["destination"] = hex(d)
    placed = place(raw,A,len(raw),rows,PLAN)
    target = t.read(A,len(raw))
    diff = [i for i,(a,b) in enumerate(zip(placed,target)) if a != b]
    check(not diff and raw[65:69] == bytes.fromhex("4883c710"), "reference")
    table = elf.get_section_by_name(".rodata."+name)
    entries = list(elf.get_section_by_name(".rela"+table.name).iter_relocations())
    check(table.data() == bytes(28) and len(entries) == 7, "seven slots")
    arms = []
    for i,r in enumerate(entries):
        label = tab.get_symbol(r["r_info_sym"])
        check(r["r_offset"] == 4*i and r["r_info_type"] == 2 and
              label["st_shndx"] == sym["st_shndx"], "table relocation")
        arms.append(A+label["st_value"]+r["r_addend"]-4*i)
    check(arms == [A+65]*2+[A+230]*3+[A+171]*2, "dispatch")
    table_bytes = struct.pack("<7i", *(x-TABLE for x in arms))
    check(table_bytes == t.read(TABLE,28), "jump data")
    for i in range(7):
        changed = bytearray(table_bytes)
        changed[4*i] ^= 1
        check(changed != t.read(TABLE,28), "table mutation")
    unwind = lib["cfi"](node,frames[A],built)
    for j in range(len(rows)):
        bad = PLAN.copy()
        bad[j] += 1
        check(place(raw,A,len(raw),rows,bad) != target, "edge control")
    mask = {r["offset"]+j for r in rows for j in range(4)}
    def matches(buf):
        return len(buf) == len(raw) and all(raw[i] == b or i in mask for i,b in enumerate(buf))
    hits = [hex(v) for v in t.bylen[len(raw)] if matches(t.read(v,len(raw)))]
    check(not matches(target[1:]) and not matches(t.read(A+1,len(raw))) and
          not matches(bytes([target[0]^1])+target[1:]), "boundary")
    check(hits == [hex(A)], "duplicate")
    helpers = {}
    for j in [1,2,4]:
        child = lib["follow"](funcs,built,rows[j])
        body = child[3].data()
        refs = lib["fields"](child)
        va = PLAN[j]
        exclude = {r["offset"]+i for r in refs for i in range(4)}
        size = frames[va]["end"]-va
        delta = None if size != len(body) else [i for i,(a,b) in enumerate(zip(body,t.read(va,size)))
                                               if i not in exclude and a != b]
        helpers[hex(va)] = dict(raw=body.hex(), symbol=child[2].name, relocations=refs,
                                target_size=size, non_field_differences=delta)
        if va == ERROR:
            check(body[:22] == t.read(va,22) and body[8:16] == bytes.fromhex("488b0789c183e103"),
                  "I/O argument dereference and tag")
        if va == TREE:
            panic = 0x64df4c0
            targets = [0x390a340,0x38fce20,0x38fb430,0x390a340,0x38fb430,panic,0x38f4e00,RESUME,panic]
            names = ["dying_next","ValidatorL1VoteAction","ActionTracker","dying_next","ActionTracker",
                     "panic_in_cleanup","drop_in_place","_Unwind_Resume","panic_in_cleanup"]
            check(t.rel[panic] == 0x1680cab, "panic")
            for r,d,n in zip(refs,targets,names,strict=True):
                check(n in r["symbol"] and r["kind"] == (9 if d == panic else 4), "tree reference")
                check(d in frames or d in (panic, RESUME), "tree entry")
                r["destination"] = hex(d)
            check(place(body,va,size,refs,targets) == t.read(va,size), "tree bytes")
            helpers[hex(va)]["unwind"] = lib["cfi"](node,frames[va],child)
        print(hex(va), len(body), "vs", size, "differences", None if delta is None else len(delta))
    print("hits", hits, "arms", *map(hex,arms))
    return dict(start=A,end=t.fde[A],component="staking",dependency="rust-core",offset=0,
                symbol="Result<ValidatorL1VoteTracker, rmp_serde::decode::Error> drop glue",
                source_sha256=digest, control=value, helpers=helpers, compiler_symbol=name,body_sha256=sha(raw),target_body_sha256=sha(target),
                raw_equal_bytes=sum(a == b for a,b in zip(raw,target)),calls=calls,caller_sha256=sha(text),
                relocations=rows,raw=raw.hex(),placed=placed.hex(),arms=arms,jump_table=table_bytes.hex(),hits=hits,unwind=unwind)


def main():
    check(Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve(), "distinct build directories")
    t = vis["Target"]()
    node = lib["Node"]()
    frames = {r["start"]:r for r in lib["eh_frame_records"](node.data)[1]}
    check(t.fde[A] == frames[A]["end"] == A+275 and t.rel[FREE] == 0x635de30, "target")
    check(all(d in frames for d in (ERROR,RING,TREE)), "helper entries")
    check(t.read(RESUME,6) == b"\xff\x25"+struct.pack("<i",0x64ee178-RESUME-6), "PLT")
    elf = lib["ELFFile"](lib["io"].BytesIO(node.data))
    slot, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
    check(slot["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
        slot["r_info_sym"]).name == "_Unwind_Resume", "JUMP_SLOT")
    row = read(Path(sys.argv[1]).resolve(),t,node,frames)
    check(row == read(Path(sys.argv[2]).resolve(),t,node,frames), "two builds")
    doc = dict(target_sha256=lib["NODE"],windows=[row],windows_total=1,bytes_total=275,raw_equal_bytes=row["raw_equal_bytes"])
    for file, data in [("census.json",(json.dumps(doc,indent=2, sort_keys=True)+"\n").encode()),("bodies.bin",bytes.fromhex(row["raw"]))]:
        if sys.argv[3:] == ["--write"]:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print(lib["NODE"], "raw", row["raw_equal_bytes"], "placed", 275, "two builds agree")


if __name__ == "__main__":
    main()
