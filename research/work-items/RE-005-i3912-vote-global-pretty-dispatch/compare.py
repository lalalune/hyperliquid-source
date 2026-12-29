"""RE-005 / #3912. Static VoteGlobalAction MessagePack dispatcher comparison."""
import argparse
from pathlib import Path
from io import BytesIO
import importlib.util
import json
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
spec = importlib.util.spec_from_file_location("hh", ROOT / "research/work-items/RE-005-i3912-vote-global-hh/census.py")
hh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hh)
dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
dis.detail = True
TAGS = """a b c d e f g h j k l m n o p q r s t u v w x y z A B C D E F G H I J K L M N O P Q R S T W X Y Z
aa bb cc dd ee ff gg hh ii jj kk mm nn oo pp qq rr ss tt uu vv ww xx yy zz AA BB CC DD EE FF HH II JJ KK LL OO PP QQ RR TT UU VV WW XX YY ZZ
aaa bbb ccc fff ggg hhh iii jjj kkk lll mmm nnn ooo ppp qqq rrr sss ttt""".split()


def decode(body, start, table, raw):
    code = {i.address: i for i in dis.disasm(body, start)}
    assert sum(i.size for i in code.values()) == len(body)
    assert body[15:40].hex() == "4989f6488b0e4883e914ba4d000000480f43d14889fb488d0d"
    assert body[44:53].hex() == "486314914801caffe2"
    assert hh.pc(body, start, 40) == table
    starts = [table + d for d in struct.unpack("<114i", raw)]
    assert len(set(starts)) == len(TAGS) == 114 and all(a in code for a in starts)
    rows = []
    for addr in starts:
        seen, path, sites, refs, prefixes = set(), [], [], [], []
        cur = addr
        while True:
            assert cur not in seen
            seen.add(cur)
            i = code[cur]
            cur += i.size
            if i.mnemonic == "ret":
                break
            if i.mnemonic == "jmp":
                cur = i.operands[0].imm
                assert cur in code
                continue
            if i.mnemonic == "call":
                assert i.bytes[0] == 0xe8 and i.operands[0].imm not in code
                sites.append((i.address, i.operands[0].imm))
                prefixes.append(b"".join(path))
                path = []
            elif "rip" in i.op_str:
                assert i.mnemonic == "lea" and i.disp_size == 4 and i.disp_offset == i.size - 4
                refs.append((i.address, cur + i.disp))
                path.append(i.bytes[:-4])
            elif i.mnemonic.startswith("j"):
                assert sites and i.operands[0].imm in code
                path.append(i.bytes[:i.imm_offset])
            else:
                path.append(i.bytes)
        assert sites
        rows.append((addr, sites, refs, prefixes))
    return rows


def read(im, va):
    body = im.body(va)
    tab = hh.pc(body, va, 40)
    raw = im.read(tab, 456)
    paths = decode(body, va, tab, raw)
    for p in paths:
        assert all(dst in im.frames for _, dst in p[1])
    return dict(frame=im.frames[va], table=hex(tab), table_hex=raw.hex(),
                body=body.hex(), sha256=hh.digest(body)), paths


def pair(left, right):
    pairs = {}
    changed, first, literals = [], [], []
    rows = []
    for tag, a, b in zip(TAGS, left, right, strict=True):
        assert len(a[1]) == len(b[1])
        for (_, dst), (_, candidate) in zip(a[1], b[1]):
            assert pairs.setdefault(dst, candidate) == candidate
        if a[3][0] != b[3][0]:
            first.append(tag)
        for k, (u, v) in enumerate(zip(a[3], b[3])):
            if u != v:
                changed.append([tag, k])
        if len(a[2]) != len(b[2]):
            literals.append(tag)
        def encode(p):
            return [hex(p[0]), [[hex(i), hex(d)] for i, d in p[1]],
                    [[hex(i), hex(d)] for i, d in p[2]]]
        rows.append([tag, encode(a), encode(b)])
    assert len(set(pairs.values())) == len(pairs) == 78
    assert sum(len(p[1]) for p in left) == 225
    return dict(first=first, changed=changed, different_reference_counts=literals, rows=rows), pairs


def graph(record):
    va = record["frame"]["start"]
    code = list(dis.disasm(bytes.fromhex(record["body"]), va))
    tab = int(record["table"],16)
    slots = [tab+d for d in struct.unpack("<114i",bytes.fromhex(record["table_hex"]))]
    starts = set(slots+[va])
    for i in code:
        if i.mnemonic.startswith('j') or i.mnemonic in ('ret','ud2'):
            starts.add(i.address+i.size)
            if i.mnemonic.startswith('j') and i.operands[0].type == cs.CS_OP_IMM:
                starts.add(i.operands[0].imm)
    blocks = {}
    for i in code:
        if i.address in starts:
            cur = i.address
            blocks[cur] = []
        blocks[cur].append(i)
    nums = {v:j for j,v in enumerate(blocks)}
    edges, calls, shapes, refs = [],[],[],[]
    for b,ins in blocks.items():
        shape = []
        for i in ins:
            k = i.address+i.size
            op = i.mnemonic
            if op.startswith('j'):
                if i.operands[0].type == cs.CS_OP_IMM:
                    edges.append((nums[b],op,nums[i.operands[0].imm]))
                else:
                    edges.append((nums[b],op,[nums[t] for t in slots]))
                shape.append(op)
            elif op == 'call':
                dest = i.operands[0].imm if i.bytes[0]==0xe8 else k+i.disp
                calls.append((nums[b],i.address,dest))
                shape.append('direct' if i.bytes[0]==0xe8 else 'indirect')
            elif 'rip' in i.op_str:
                refs.append((nums[b],i.address,k+i.disp))
                shape.append(i.bytes[:-4].hex())
            else:
                shape.append(i.bytes.hex())
        shapes.append(shape)
    return edges,calls,refs,shapes


FIELDS = dict(I="i", K="c n u", L="t a r", N="s j", R="o d m", gg="i s", hh="a e",
              nn="t a", qq="d t u", rr="d o", ss="d o", tt="d r", uu="d m", yy="a e",
              HH="h s n", II="scale", UU="mti mdo mdod mnd mao mnao mnaq den",
              XX="q i", aaa="g v", lll="t e")
CONSTANT = set("a c g j l r x H J Q W jj BB DD JJ PP QQ YY fff ggg kkk mmm nnn qqq".split())


def references(im, paths):
    checked = {}
    for tag, p in zip(TAGS, paths, strict=True):
        expected = [] if tag in CONSTANT else [tag] + FIELDS.get(tag, "").split()
        for (_,addr),key in zip(p[2], expected, strict=True):
            assert im.read(addr,len(key)) == key.encode(), (tag,key)
            assert checked.setdefault(addr,key) == key
    assert len(checked) == 105


def consistency(left, right, control, projected=False, exact=False):
    a,b = graph(left),graph(right)
    assert len(a[3]) == len(b[3]) == 255 and a[0] == b[0] and len(a[0]) == 231
    assert len(a[1]) == len(b[1]) == 191
    assert len(a[2]) == 140 and len(b[2]) == (131 if control else 140)
    for k, n in ((1,82),(2,106)):
        if k == 2 and control:
            continue
        assert [i for i,_,_ in a[k]] == [i for i,_,_ in b[k]]
        assert len({x[2] for x in a[k]}) == len({x[2] for x in b[k]}) == n
        assert len({(x[2],y[2]) for x,y in zip(a[k], b[k])}) == n
    changed = [i for i,(u,v) in enumerate(zip(a[3],b[3])) if u != v]
    assert len(changed) == (0 if exact else 43 if control else 13 if projected else 17)
    return changed


def damage(record, offset):
    body = bytearray.fromhex(record["body"])
    body[offset] ^= 1
    return dict(record,body=body.hex())


def reject(test):
    try:
        test()
    except (AssertionError, KeyError, struct.error):
        return
    raise AssertionError("mutation survived")


def controls(left,right,exact=False):
    consistency(left, right, False, exact=exact)
    edges,calls,refs,_ = graph(right)
    start = right["frame"]["start"]
    table = bytes.fromhex(right["table_hex"])
    swapped = dict(right,table_hex=(table[4:8]+table[:4]+table[8:]).hex())
    reject(lambda:consistency(left, swapped, False))
    reject(lambda:consistency(left,dict(right, table_hex=table[:-1].hex()),False,exact=exact))
    reject(lambda:decode(bytes.fromhex(right["body"]),start,int(right["table"],16),bytes(456)))
    for group, skip in ((calls,1),(refs,3)):
        counts = {}
        for _,_,dst in group:
            counts[dst] = counts.get(dst,0)+1
        site = next(i for _,i,d in group if counts[d]>1)
        reject(lambda:consistency(left,damage(right,site-start+skip),False,exact=exact))
    print("Swapped, short and repeated slots plus broken shared call and literal rejected")


def unwind(im, va):
    frame = im.frames[va]
    def record(addr):
        return im.read(addr, 4 + int.from_bytes(im.read(addr,4),"little"))
    c, f = frame["cie"], frame["fde"]
    cie, fde = record(c), record(f)
    assert cie[9:14] == b"zPLR\0" and cie[18] == 0x9b and cie[23:25] == b"\x1b\x1b"
    assert hh.pc(fde,f,8)-4 == va and hh.pc(fde,f,17)-4 == frame["lsda"]
    assert int.from_bytes(fde[12:16],"little") == len(im.body(va)) and fde[16] == 4
    head = im.read(frame["lsda"], 4)
    assert head[:2] == b"\xff\x9b"
    n = head[2]+3 if head[2]<128 else 4+(head[2]&127)+(head[3]<<7)
    lsda = im.read(frame["lsda"],n+1)
    assert lsda[-1]==0
    return dict(cie=cie.hex(),fde=fde.hex(),lsda=lsda.hex(),
                personality=im.relative[hh.pc(cie,c,19)-4])


def cfi_diff(node,dst,im,src):
    a,b = unwind(node,dst),unwind(im,src)
    result = {}
    for key,skip in (("cie",range(19,23)),("fde",set(range(4,12)) | set(range(17,21))),("lsda",())):
        u,v = bytes.fromhex(a[key]), bytes.fromhex(b[key])
        result[key] = abs(len(u)-len(v)) + sum(x!=y for i,(x,y) in enumerate(zip(u,v)) if i not in skip)
    return dict(target=a, candidate=b, differences=result)


def operands(node,dst,im,src,spans):
    names = {0x46777d0: {29:"UnvalidatedCollection",143:"UnvalidatedString"},
             0x467a3d0: {29:"DecimalString",143:"Unvalidated"}}
    rows = []
    for off,kind,_ in spans:
        u = hh.pc(node.body(dst),dst,off)
        v = hh.pc(im.body(src),src,off)
        if kind == 2:
            label = names[dst][off]
            assert node.read(u,len(label)) == im.read(v,len(label)) == label.encode()
            rows.append([off,hex(u),hex(v),label])
        elif kind == 9:
            rows.append([off,hex(u),hex(v),hex(node.relative[u]),hex(im.relative[v])])
        else:
            rows.append([off,hex(u),hex(v)])
    return rows


def embedded_keys(node, im, a, b):
    """Follow only the first call from slots lacking a caller key."""
    evidence = {}
    for tag, target, source in zip(TAGS, a, b, strict=True):
        if tag not in CONSTANT:
            continue
        t, s = target[1][0][1], source[1][0][1]
        key = tag.encode()
        code = list(dis.disasm(node.body(t), t))
        idx, = [j for j,i in enumerate(code)
                if i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")
                and node.read(i.address+i.size+i.disp, len(key)) == key]
        lea = code[idx]
        ptr = lea.address + lea.size + lea.disp
        call = next(i for i in code[idx+1:] if i.mnemonic == "call")
        setup = node.read(lea.address, call.address+call.size-lea.address)
        assert b"\xb9"+struct.pack("<I",len(key)) in setup and call.bytes[0] == 0xe8
        stores = []
        for i in dis.disasm(im.body(s),s):
            if i.mnemonic != "mov" or i.operands[0].type != cs.CS_OP_MEM:
                continue
            dst, value = i.operands
            if value.type != cs.CS_OP_IMM or not dst.mem.index:
                continue
            offset = dst.mem.disp
            part = key[offset:offset+dst.size]
            if (offset in (0,2) and len(part) == dst.size
                    and value.imm == int.from_bytes(part,"little")):
                stores.append([hex(i.address),i.bytes.hex(),i.op_str,offset,part.hex(),
                               dst.mem.base,dst.mem.index,dst.mem.scale])
        for k in (0,1):
            group = stores[k::2] if len(key)<3 else stores[2*k:2*k+2]
            assert len({tuple(row[5:]) for row in group}) == 1
            assert b"".join(bytes.fromhex(row[4]) for row in sorted(group,key=lambda r:r[3])) == key
        assert len(stores) == (4 if len(key)==3 else 2)
        evidence[tag] = [hex(lea.address),hex(ptr),setup.hex(),hex(call.operands[0].imm),
                         [row[:5] for row in stores]]
    assert len(evidence)==24
    print("24 keys confirmed by target slice operands and candidate immediate stores")
    return evidence


def check(node, folder, target, control):
    im = hh.Image(folder / "vote")
    syms = {s["st_value"]:s.name for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"}
    va, = [v for v, s in syms.items() if "VoteGlobalAction" in s and "serialize" in s]
    left, a = read(node, target)
    right, b = read(im, va)
    changed = consistency(left,right,control)
    references(node, a)
    if not control:
        references(im, b)
        controls(left,right)
    diff, pairs = pair(a, b)
    assert diff["first"] == (["h","u","v","w"] if control else [])
    assert len(diff["changed"]) == (42 if control else 17)
    assert len(node.body(target)) == 9877 and len(im.body(va)) == (9724 if control else 9902)
    assert len(graph(right)[0][0][2]) == 114
    print(folder.name, hex(target), len(node.body(target)), len(im.body(va)),
          "first", diff["first"], "all changed", len(diff["changed"]),
          "refs", diff["different_reference_counts"])
    objfile, = folder.glob("vote.vote.*.rcgu.o")
    obj = ELFFile(BytesIO(objfile.read_bytes()))
    sections = {s.name:s for s in obj.iter_sections()}
    demangled = subprocess.check_output(["c++filt", *[syms[d] for d in pairs.values()]], text=True).splitlines()
    helpers = []
    for (dst, source), name in zip(pairs.items(), demangled, strict=True):
        u, v = node.body(dst), im.body(source)
        item = [hex(dst),hex(source),len(u),len(v),name]
        if len(u) == len(v):
            key = ".text." + syms[source]
            if key in sections:
                raw = sections[key].data()
                assert len(raw) == len(v)
                rels = sections.get(".rela" + key)
                spans = [] if rels is None else [[r["r_offset"],r["r_info_type"],r["r_addend"]]
                                               for r in rels.iter_relocations()]
                assert all(k in (2,4,9) and add == -4 for off,k,add in spans)
                mask = {j for off,_,_ in spans for j in range(off,off+4)}
                assert all(raw[i] == x for i,x in enumerate(v) if i not in mask)
                bad = [i for i,x in enumerate(u) if i not in mask and x != v[i]]
                item.extend([sum(x==y for x,y in zip(u,v)), len(u)-len(mask), len(bad), spans, hh.digest(v)])
                if not bad:
                    cfi = cfi_diff(node,dst,im,source)
                    assert not any(cfi["differences"].values())
                    item.extend([operands(node,dst,im,source,spans), cfi, v.hex()])
        helpers.append(item)
    print("same size",sum(h[2]==h[3] for h in helpers),"fixed equal",
          [(h[0],h[2]) for h in helpers if len(h)>5 and not h[7]])
    matches = [h[0] for h in helpers if len(h)>5 and not h[7]]
    assert matches == (["0x467a3d0"] if control else ["0x467bf70","0x46777d0","0x467a3d0"])
    cfi = cfi_diff(node,target,im,va)
    print("Unwind differences", cfi["differences"])
    embedded = {} if control else embedded_keys(node, im, a, b)
    record = dict(embedded=embedded, node=left, candidate=right, paths=diff, helpers=helpers, changed_blocks=changed, unwind=cfi)
    # Resolve every grow_one edge even though the linked helper differs.
    growth, = {int(row[4], 16) for h in helpers if len(h) > 10
               for row in h[10] if row[1] == "0x64e5f98" and row[3] == "0x43bc0c0"}
    original, rebuilt = node.body(0x43bc0c0), im.body(growth)
    assert "grow_one" in syms[growth] and (len(original), len(rebuilt)) == (100, 152)
    assert original[44:50] == bytes.fromhex("41b950000000")
    assert hh.pc(original, 0x43bc0c0, 54) == 0x43bd550
    assert bytes.fromhex("48c1e1044c8d3489") in rebuilt
    record["growth"] = [hex(growth), original.hex(), rebuilt.hex()]
    if not control:
        import frames
        record["exceptions"] = frames.verify(record, node, im, syms)
    return record


def projections(node, folder, target, baseline):
    """Validate ten by-value changes against the original machine-code paths."""
    import frames
    im = hh.Image(folder / "vote")
    symbols = {s["st_value"]: s.name for s in im.elf.get_section_by_name(".symtab").iter_symbols()
               if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"}
    va, = [addr for addr, sym in symbols.items() if "VoteGlobalAction" in sym and "serialize" in sym]
    left, a = read(node, target)
    right, b = read(im, va)
    assert len(im.body(va)) == 9886
    references(im, b)
    changed = consistency(left, right, False, projected=True)
    paths, pairs = pair(a, b)
    assert paths["first"] == []
    before = {tuple(x) for x in baseline["paths"]["changed"]}
    now = {tuple(x) for x in paths["changed"]}
    assert before - now == {("B", 2), ("dd", 2), ("gg", 2), ("tt", 2)}
    assert len(now) == 13 and not now - before
    for tag in ("A", "C", "D", "M", "Z", "aa"):
        j = TAGS.index(tag)
        old, new = a[j][3][2], b[j][3][2]
        assert old.count(bytes.fromhex("418b5608")) == 1
        assert new == old.replace(bytes.fromhex("418b5608"), bytes.fromhex("410fb65608"))
    # The second tuple argument is only consumed through dl at this store.
    assert node.read(0x4674463, 4) == bytes.fromhex("88542401")
    assert node.body(0x4674450)[19:23] == node.read(0x4674463, 4)
    results = {}
    for dst in (0x4674450, 0x46744f0, 0x4675930, 0x467d2b0):
        src = pairs[dst]
        assert ("4elem" if dst != 0x467d2b0 else "5field") in symbols[src]
        results[hex(dst)] = [hex(src), len(node.body(dst)), len(im.body(src)), hh.digest(im.body(src))]
    record = dict(node=left, candidate=right, changed_blocks=changed, fields=results,
                  changed_paths=paths["changed"], unwind=cfi_diff(node, target, im, va))
    record["exceptions"] = frames.verify(record, node, im, symbols, projected=True)
    print(folder.name, hex(target), "9886 vs 9877, 13 changed blocks", record["unwind"]["differences"])
    print("By-value callees", results)
    return record


def run(node, root):
    result = {mode:check(node, root/mode, target, mode=="control") for mode,target in
            (("named",0x46c3d40),("owned",0x46bae40),("control",0x46c3d40))}
    for mode, target in (("named", 0x46c3d40), ("owned", 0x46bae40)):
        result["fields-" + mode] = projections(node, root / ("fields-" + mode), target, result[mode])
    return result


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("requires assertions")
    node = hh.Image(ROOT / "artifacts/node/115/hl-node", hh.SHA)
    hh.callers(node,0x4678210)
    parser = argparse.ArgumentParser()
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    assert args.first.resolve() != args.second.resolve()
    result = run(node,args.first)
    assert result == run(node,args.second)
    print("Two builds agree for",hh.SHA)
    report = HERE/"comparison.json"
    raw = json.dumps(dict(target=hh.SHA, modes=result),sort_keys=True,separators=(",",":"))+"\n"
    if args.save:
        report.write_text(raw, encoding="utf-8")
    assert report.read_text(encoding="utf-8") == raw
