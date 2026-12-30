"""Static complete FDE comparison for node #115 VoteGlobalAction pretty JSON."""
import argparse
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import compare as model
import frames

hh = model.hh
WINDOW_PREFIX = "node115-aw-vote-global-pretty-dispatch-"
MODES = (("pretty", 0x46bd4e0),)
SIZE = 7861


def relocations(obj, section):
    tab = obj.get_section_by_name(".rela" + section)
    syms = obj.get_section(tab["sh_link"])
    rows = []
    for r in tab.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        label = sym.name or obj.get_section(sym["st_shndx"]).name
        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                         addend=r["r_addend"], symbol=label))
    return rows


def verify_table(rows, symbol, target, rebuilt):
    assert len(rows) == 114
    for j, row in enumerate(rows):
        delta = row["addend"] - 4*j
        assert row == dict(offset=4*j, width=4, kind=2, addend=delta+4*j, symbol=".text."+symbol)
        for side in (target, rebuilt):
            entry = struct.unpack_from("<i", bytes.fromhex(side["table_hex"]), j*4)[0]
            assert int(side["table"], 16) + entry == side["frame"]["start"] + delta



def positions(body):
    sites = {}
    counts = Counter()
    code = {i.address: i for i in model.dis.disasm(body, 0)}
    assert sum(i.size for i in code.values()) == SIZE
    for i in code.values():
        if i.mnemonic.startswith("j"):
            if i.operands[0].type != model.cs.CS_OP_IMM:
                assert i.address == 40 and i.op_str == "rcx"
                continue
            if i.operands[0].imm in code:
                continue
            assert i.bytes[0] == 0xe9
        elif i.mnemonic != "call" and "rip" not in i.op_str:
            continue
        kind = 2 if i.mnemonic == "lea" else 9 if i.bytes[0] == 255 else 4
        off = i.imm_offset if kind == 4 else i.disp_offset
        assert off == i.size - 4
        counts[i.mnemonic] += 1
        sites[i.address+off] = kind
    assert counts == dict(lea=140, call=165, jmp=26)
    assert Counter(sites.values()) == {2: 140, 4: 190, 9: 1}
    return sites


def read(im, va):
    body = im.body(va)
    assert body[7:29].hex() == "4889fb488b074883e814b94d000000480f43c8488d05"
    assert body[33:42].hex() == "48630c884801c1ffe1"
    tab = hh.pc(body, va, 29)
    return dict(frame=im.frames[va], table=hex(tab), table_hex=im.read(tab,456).hex(),
                body=body.hex(), sha256=hh.digest(body))


def slots(record):
    tab = int(record["table"], 16)
    offsets = struct.unpack("<114i", bytes.fromhex(record["table_hex"]))
    base = record["frame"]["start"]
    body = bytes.fromhex(record["body"])
    code = {i.address:i for i in model.dis.disasm(body, base)}
    assert len(set(offsets)) == 114
    rows = {}
    for tag, off in zip(model.TAGS, offsets, strict=True):
        cur = tab+off
        seen, refs, sites = set(), [], []
        while True:
            assert cur in code and cur not in seen
            seen.add(cur)
            i = code[cur]
            cur += i.size
            if i.mnemonic == "ret":
                break
            if i.mnemonic == "jmp" and i.operands[0].imm in code:
                cur = i.operands[0].imm
            elif i.mnemonic in ("call", "jmp"):
                assert i.bytes[0] in (232,233)
                sites.append([i.address-base, i.mnemonic, hex(i.operands[0].imm)])
                if i.mnemonic == "jmp":
                    break
            elif "rip" in i.op_str:
                assert i.mnemonic == "lea"
                refs.append([cur-base-4, hex(cur+i.disp)])
            elif i.mnemonic.startswith("j"):
                assert i.mnemonic in ("jo","jno","je","jne")
                if i.mnemonic in ("jno","je"):
                    cur = i.operands[0].imm
        assert sites
        keys = [] if tag in model.CONSTANT else [tag] + model.FIELDS.get(tag,"").split()
        for pair,key in zip(refs,keys,strict=True):
            pair.append(key)
        rows[tag] = [tab+off-base,sites,refs]
    return rows


def embedded(im, rows):
    out = {}
    for tag in sorted(model.CONSTANT):
        va = int(rows[tag][1][0][2],16)
        code = list(model.dis.disasm(im.body(va),va))
        j, = [k for k,i in enumerate(code) if i.mnemonic == "lea"
              and i.op_str.startswith("rsi, [rip") and im.read(i.address+i.size+i.disp,len(tag)) == tag.encode()]
        lea = code[j]
        call = next(i for i in code[j+1:] if i.mnemonic=="call")
        block = im.read(lea.address,call.address+call.size-lea.address)
        assert b"\xba"+struct.pack("<I",len(tag)) in block and call.bytes[0]==232, tag
        out[tag] = [hex(lea.address),hex(lea.address+lea.size+lea.disp),block.hex(),hex(call.operands[0].imm)]
    return out


def exceptions(record):
    body = bytes.fromhex(record["node"]["body"])
    code = {i.address:i for i in model.dis.disasm(body,0)}
    frame = record["unwind"]["target"]
    cfi = frames.frame_rows(bytes.fromhex(frame["fde"]))
    assert len(cfi)==443 and all(pc in code for pc,_,_ in cfi)
    stream = BytesIO(bytes.fromhex(frame["lsda"]))
    assert stream.read(5).hex()=="ff9b8c0401"
    size = frames.uleb(stream)
    end = stream.tell()+size
    intervals, covered, pads = [], [], set()
    last = 0
    while stream.tell()<end:
        start, length, pad, action = [frames.uleb(stream) for _ in range(4)]
        assert last <= start in code and length
        last = start+length
        assert last in code or last==SIZE
        for pc,i in code.items():
            if start<=pc<last and i.mnemonic=="call":
                assert pc+i.size<=last
                covered.append(pc)
        if pad:
            pads.add(pad)
            if action:
                assert action==1 and code[pad].bytes[:2]==b"\xff\x15"
            else:
                assert code[pad+8].mnemonic=="call"
                assert hh.pc(body,record["start"],pad+9) in (0x46eb800,0x46eb8b0)
        intervals.append([start,last,pad,action])
    assert stream.tell()==end and stream.read().hex()=="7f000000"
    assert last==SIZE and len(intervals)==89 and len(pads)==35
    assert covered==[pc for pc,i in code.items() if i.mnemonic=="call"]
    return intervals


def helper(node, im, obj, dst, addr, name):
    left, right = node.body(dst), im.body(addr)
    data = dict(address=hex(addr), name=name, sizes=[len(left),len(right)],
                digests=[hh.digest(left),hh.digest(right)])
    if len(left)==len(right):
        if dst in (0x471cb10,0x471d200):
            # Both constructors use the plain zR CIE without an LSDA.
            def plain(image,va):
                frame=image.frames[va]
                assert frame["lsda"] is None
                cie,fde=frame["cie"],frame["fde"]
                def get(address):
                    length=int.from_bytes(image.read(address,4),"little")
                    return image.read(address,length+4)
                assert get(cie)[9:12]==b"zR\0"
                return [get(cie).hex(),get(fde).hex()]
            a,b=plain(node,dst),plain(im,addr)
            assert a[0]==b[0] and a[1][:8]+a[1][24:]==b[1][:8]+b[1][24:]
            data["plain_frames"]=[a,b]
        else:
            data["unwind"]=model.cfi_diff(node,dst,im,addr)
            assert not any(data["unwind"]["differences"].values())
        section = ".text."+name
        old = obj.get_section_by_name(section).data()
        rel = relocations(obj,section)
        assert all(r["kind"] in (2,4,9) and r["addend"]==-4 for r in rel)
        assert hh.compare(old,right,rel)["relocation_qualified"]
        assert hh.compare(right,left,rel)["relocation_qualified"]
        data.update(linked=right.hex(),relocations=rel, text=old.hex(), comparison=hh.compare(old,left,rel),
                    bindings=[[r["offset"],hex(hh.pc(left,dst,r["offset"])),
                               hex(hh.pc(right,addr,r["offset"]))] for r in rel])
    return data
def rebuild(node, folder, mode, va):
    path = folder / "retained"
    im = hh.Image(path / "vote")
    funcs = {s["st_value"]: s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
             if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"}
    src, = [v for v,s in funcs.items() if "VoteGlobalAction" in s.name and "serialize" in s.name]
    symbol = funcs[src].name
    assert funcs[src]["st_size"] == len(im.body(src)) == SIZE
    left, right = read(node,va), read(im,src)
    a, b = slots(left), slots(right)
    pairs = {}
    record = dict(node=left,candidate=right,unwind=model.cfi_diff(node,va,im,src), slots=a,linked_slots=b)
    assert not any(record["unwind"]["differences"].values())
    names = {addr:s.name for addr,s in funcs.items()}
    record["exceptions"] = exceptions(dict(record,start=va))
    record["embedded"] = [embedded(node,a),embedded(im,b)]
    f, = path.glob("vote.vote.*.rcgu.o")
    obj = model.ELFFile(BytesIO(f.read_bytes()))
    assert obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"
    section = ".text." + symbol
    raw = obj.get_section_by_name(section).data()
    rows = relocations(obj, section)
    table = relocations(obj, ".rodata." + symbol)
    verify_table(table, symbol, left, right)
    target, linked = node.body(va), im.body(src)
    assert hh.compare(raw, linked, rows)["relocation_qualified"]
    bindings, helpers = [], {}
    for r in rows:
        off, kind, sym = r["offset"], r["kind"], r["symbol"]
        dst, addr = hh.pc(target, va, off), hh.pc(linked, src, off)
        bindings.append([off, hex(dst), hex(addr)])
        if kind == 2:
            if off == 29:
                assert sym == ".rodata." + symbol
            else:
                if sym.startswith(".Lanon."):
                    ref, = obj.get_section_by_name(".symtab").get_symbol_by_name(sym)
                    start = ref["st_value"]
                    data = obj.get_section(ref["st_shndx"]).data()[start:start+ref["st_size"]]
                else:
                    data = obj.get_section_by_name(sym).data()
                assert 1 <= len(data) <= 5
                assert data == node.read(dst, len(data)) == im.read(addr, len(data))
                bindings[-1].append(data.decode("ascii"))
        elif kind == 9:
            assert "panic_in_cleanup" in sym and dst == 0x64df4c0
            assert names[im.relative[addr]] == sym
            bindings[-1].extend([hex(node.relative[dst]), hex(im.relative[addr])])
        elif dst == 0x63f0a50:
            assert sym == "_Unwind_Resume" and im.read(addr, 2) == node.read(dst, 2) == b"\xff\x25"
        else:
            assert sym == ".text." + names[addr]
            assert pairs.setdefault(dst, addr) == addr
            if hex(dst) not in helpers:
                helpers[hex(dst)] = helper(node, im, obj, dst, addr, names[addr])
    assert len(helpers) == len(set(pairs.values())) == 79
    record.update(start=va, end=va+SIZE, symbol=symbol, relocations=rows, bindings=bindings,
                  helpers=helpers, table_relocations=table, target_body_sha256=hh.digest(target),
                  source_body_sha256=hh.digest(raw), comparison=hh.compare(raw, target, rows),
                  linked_raw_equal=sum(x == y for x,y in zip(target, linked)))
    return raw, record


def controls(node,folder):
    cases = {}
    for name, extent in (("infer",7857), ("promote",7876)):
        im = hh.Image(folder/name/"vote")
        src, = [s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
                if s["st_size"] and "VoteGlobalAction" in s.name and "serialize" in s.name]
        assert len(im.body(src)) == extent
        cases[name] = read(im,src)
    return cases


def check_paths(rec):
    a, b = slots(rec["node"]), slots(rec["candidate"])
    assert (a,b) == (rec["slots"],rec["linked_slots"])
    keys = {off:key for _,_,refs in a.values() for off,_,key in refs}
    assert len(keys)==139
    by_off = {row[0]: row for row in rec["bindings"]}
    for tag,(entry,sites,refs) in a.items():
        other, calls, literals = b[tag]
        assert entry==other
        for (off,kind,dest),(pos,op,addr) in zip(sites,calls,strict=True):
            assert (off,kind)==(pos,op)
            assert by_off[off+1][1:]==[dest,addr]
        for (off,dest,key),(pos,addr,label) in zip(refs,literals,strict=True):
            assert (off,key)==(pos,label)
            assert by_off[off][1:]==[dest,addr,key]


def verify_unwind(rec):
    u=rec["unwind"]
    for key,skip in (("cie",range(19,23)),("fde",set(range(4,12)) | set(range(17,21))),("lsda",())):
        a,b=(bytes.fromhex(u[side][key]) for side in ("target","candidate"))
        assert all(i in skip or x==y for i,(x,y) in enumerate(zip(a,b,strict=True)))
    assert exceptions(rec)==rec["exceptions"]


def negative(rec):
    a,b=rec["node"],rec["candidate"]
    table=rec["table_relocations"]
    symbol=rec["symbol"]
    raw=b["table_hex"]
    for bad in (raw[8:16]+raw[:8]+raw[16:],raw[:8]+raw[:8]+raw[16:]):
        frames.reject(lambda: verify_table(table,symbol,a,dict(b,table_hex=bad)))
    frames.reject(lambda: verify_table(table[:-1],symbol,a,b))
    bad=[row.copy() for row in rec["bindings"]]
    bad[1][2]=bad[0][2]
    frames.reject(lambda: check_paths(dict(rec,bindings=bad)))
    bad=[row.copy() for row in rec["bindings"]]
    next(row for row in bad if len(row)==4)[3]="?"
    frames.reject(lambda: check_paths(dict(rec,bindings=bad)))
    u=rec["unwind"]
    for key in ("fde","lsda"):
        data=bytearray.fromhex(u["candidate"][key])
        data[24]^=1
        corrupt=dict(u,candidate=dict(u["candidate"],**{key:data.hex()}))
        frames.reject(lambda:verify_unwind(dict(rec,unwind=corrupt)))
    print("Swapped, repeated and missing slots, changed call, literal, CFI and LSDA rejected")


def generate(node, folder):
    data, records = b"", []
    for mode, va in MODES:
        raw, record = rebuild(node, folder, mode, va)
        record["source_offset"] = len(data)
        data += raw
        records.append(record)
    return data, dict(caller=hh.callers(node, 0x46767c0)[0],target_sha256=hh.SHA, records=records, controls=controls(node, folder))


def verify(node, data, report):
    assert report["target_sha256"] == hh.SHA and len(data) == SIZE
    assert report["caller"] == hh.callers(node, 0x46767c0)[0]
    for j, ((mode, va), rec) in enumerate(zip(MODES, report["records"], strict=True)):
        assert (rec["start"], rec["end"], rec["source_offset"]) == (va, va+SIZE, j*SIZE)
        raw = data[j*SIZE:(j+1)*SIZE]
        target = read(node, va)
        assert rec["node"] == target and rec["target_body_sha256"] == target["sha256"]
        assert rec["source_body_sha256"] == hh.digest(raw)
        rebuilt = rec["candidate"]
        src = rebuilt["frame"]["start"]
        linked = bytes.fromhex(rebuilt["body"])
        assert hh.digest(linked) == rebuilt["sha256"] and rebuilt["frame"]["end"] == src+SIZE
        assert rec["unwind"]["target"] == model.unwind(node, va)
        assert not any(rec["unwind"]["differences"].values())
        verify_unwind(rec)
        assert rec["table_relocations"][0]["symbol"] == ".text." + rec["symbol"]
        verify_table(rec["table_relocations"], rec["symbol"], target, rebuilt)
        check_paths(rec)
        assert rec["embedded"][0] == embedded(node,rec["slots"])
        negative(rec)
        original = node.body(va)
        rows = rec["relocations"]
        assert len(rows) == 331
        assert positions(original) == {r["offset"]:r["kind"] for r in rows}
        for r, bind in zip(rows, rec["bindings"], strict=True):
            off = r["offset"]
            assert r["addend"] == -4 and r["width"] == 4 and raw[off:off+4] == bytes(4)
            dst, cand = hh.pc(original, va, off), hh.pc(linked, src, off)
            assert bind[:3] == [off, hex(dst), hex(cand)]
            if r["kind"] == 2 and off != 29:
                assert node.read(dst, len(bind[3])) == bind[3].encode("ascii")
            if r["kind"] == 4 and dst != 0x63f0a50:
                h = rec["helpers"][hex(dst)]
                assert h["address"] == hex(cand) and ".text." + h["name"] == r["symbol"]
                assert len(node.body(dst)) == h["sizes"][0] and hh.digest(node.body(dst)) == h["digests"][0]
        result = hh.compare(raw, original, rows)
        assert result == rec["comparison"] and result["relocation_qualified"]
        assert hh.compare(linked, original, rows)["relocation_qualified"]
        assert result["equal_non_relocation_bytes"] == 6537
        assert rec["linked_raw_equal"] == sum(x == y for x,y in zip(original,linked))
        print(mode, hex(va), "ET_REL", result["raw_equal_bytes"], "linked", rec["linked_raw_equal"],
              "of", SIZE, "raw. Equal outside 331 RELA", result["equal_non_relocation_bytes"])
        for offset in [0, 28, 33, 7850, 7856]:
            bad = bytearray(raw)
            bad[offset] ^= 1
            assert hh.compare(bad, original, rows)["non_relocation_difference_offsets"] == [offset]
        for index in [0, 165, 330]:
            assert not hh.compare(raw, original, rows[:index]+rows[index+1:])["relocation_qualified"]
        print("Five fixed byte changes and missing first, middle, last relocations rejected")
        good=[]
        for dst, row in rec["helpers"].items():
            if "comparison" in row:
                result=hh.compare(bytes.fromhex(row["text"]),node.body(int(dst,16)),row["relocations"])
                assert row["comparison"]==result
                nested=bytes.fromhex(row["linked"])
                assert hh.digest(nested)==row["digests"][1]
                assert hh.compare(nested,node.body(int(dst,16)),row["relocations"])["relocation_qualified"]
                for item, binding in zip(row["relocations"],row["bindings"],strict=True):
                    off=item["offset"]
                    va0,addr=int(dst,16),int(row["address"],16)
                    assert binding==[off,hex(hh.pc(node.body(va0),va0,off)),hex(hh.pc(nested,addr,off))]
                if result["relocation_qualified"]:
                    good.append(dst)
        assert len(good)==14
        print("14 of 79 direct helpers equal outside RELA", sorted(good))
        for key,extent in (("infer",7857),("promote",7876)):
            case=report["controls"][key]
            assert len(bytes.fromhex(case["body"]))==extent
            paths=slots(case)
            edges=[paths[tag][1][0][1] for tag in ("W","jj")]
            assert edges==(["call"] if key=="infer" else ["jmp"])*2
            print(key,extent,"rejected, W and jj",edges)
        print("114 slots, 24 embedded keys, 443 CFI operations, 89 LSDA intervals",hh.SHA)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for j, ((mode, va), r) in enumerate(zip(MODES, records, strict=True)):
        assert r["start"] == va and r["end"] == va+SIZE
        assert r["comparison"]["relocation_qualified"]
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"),
            label=f"VoteGlobalAction JSON {mode} {va:#x}", target="node115",
            component="action-wire", start=va, end=va+SIZE,
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust VoteGlobalAction serde derive with outlined inner serializers, rustc 1.95.0 ThinLTO",
            boundary_basis="Action caller, complete node #115 .text FDE and matching linked FDE and symbol extent. 114 table destinations, CFI and LSDA checked. Callee differences in census.",
            relocations=dict(path=evidence, pointer=["records", j, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("requires assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    node = hh.Image(ROOT/"artifacts/node/115/hl-node", hh.SHA)
    blob, census = HERE/"bodies.bin", HERE/"census.json"
    if args.builds:
        first, second = args.builds
        assert first.resolve() != second.resolve()
        data, doc = generate(node, first)
        assert (data, doc) == generate(node, second)
        print("Two builds agree")
        verify(node, data, doc)
        if args.save:
            blob.write_bytes(data)
            census.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True)+"\n", encoding="utf-8")
        assert blob.read_bytes() == data and json.loads(census.read_text(encoding="utf-8")) == doc
    else:
        assert not args.save
        verify(node, blob.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
