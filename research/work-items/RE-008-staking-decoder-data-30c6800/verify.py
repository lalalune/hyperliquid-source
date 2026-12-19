"""RE-008 #3928. Check the data and unwind records behind fourteen #115 decoder FDEs."""
import collections
import json
from pathlib import Path
import runpy
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
BASE = ITEMS / "RE-008-alt-vote-trackers"
vis = runpy.run_path(str(ITEMS / "RE-008-alt-state-decoders/census.py"))
lib = runpy.run_path(str(ITEMS / "RE-008-staking-row208-3bcbc80/census.py"))
check, sha = lib["check"], lib["sha"]
PAIRS = [(0x307f020, 0x48acec0), (0x30c6800, 0x4aa3b80), (0x31995c0, 0x4bcfb20),
         (0x31e0c00, 0x4968b50), (0x32379c0, 0x4982ab0), (0x327bf30, 0x4ab4e10),
         (0x33a7340, 0x48b0650)]
PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs"
FMT = 0x5c4f180


def contains(t, section, addr, length):
    start, _, size, _ = t.sec[section]
    return start <= addr and addr + length <= start + size


def descriptor(t, obj, i, addr, method):
    raw = obj.bytes(i)
    check(contains(t, ".data.rel.ro", addr, len(raw)), "descriptor bounds")
    (ptr, (kind, sym, addend)), = obj.relocs[i].items()
    check(kind == 1 and not addend and ptr in (0, 24) and raw[ptr:ptr+8] == bytes(8), "R_X86_64_64")
    check(raw == t.read(addr, len(raw)), "record content at " + hex(addr))
    slots = [x for x in range(addr, addr+len(raw), 8) if x in t.rel]
    check(slots == [addr+ptr], "single relative slot")
    dest = t.rel[addr+ptr]
    if ptr == 24:
        check(raw == struct.pack("<4Q", 0, 16, 8, 0) and sym.name == method and dest == FMT, "vtable")
        role = "Expected::fmt"
    else:
        n, = struct.unpack_from("<Q", raw, 8)
        j, off, _ = obj.referent(sym, addend)
        literal = obj.bytes(j)[off:off+n]
        check(len(literal) == n and contains(t, ".rodata", dest, n) and
              t.read(dest, n) == literal and t.read(dest+1, n) != literal, "string")
        role = literal.decode()
        if literal == PATH:
            check(len(raw) == 24 and t.read(dest+n, 1) == b"\0", "Location")
            line, col = struct.unpack_from("<II", raw, 16)
            role = f"decode.rs {line}:{col}"
        elif literal == b"failed to fill whole buffer":
            check(len(raw) == 24 and raw[16:] == bytes([37])+bytes(7), "I/O record")
        else:
            check(len(raw) == 16 and literal.startswith(b"struct "), "expectation")
    return dict(role=role, raw=raw.hex(), relative=ptr, to=hex(dest))


def corrupt_descriptor(t, obj, i, addr, method):
    """Test the same comparator with a changed record and a redirected RELATIVE."""
    ptr, = obj.relocs[i]
    saved, original = obj.bytes(i), t.rel[addr+ptr]
    for control in ("record", "relative"):
        try:
            if control == "record":
                data = bytearray(saved)
                data[-1] ^= 1
                obj.data[i] = bytes(data)
            else:
                # The replacement formatter has identical instructions.
                t.rel[addr+ptr] = 0x1529d40 if ptr else original+1
            descriptor(t, obj, i, addr, method)
        except ValueError:
            pass
        else:
            raise ValueError("accepted " + control)
        finally:
            obj.data[i], t.rel[addr+ptr] = saved, original



def jump_data(obj, fn, i, start):
    """Apply section-symbol PC32 relocations to an entire compiler table group."""
    data = obj.bytes(i)
    check(data == bytes(len(data)) and len(data) == 4*len(obj.relocs[i]), "jump input")
    labels = []
    for p in range(0, len(data), 4):
        k, sym, add = obj.relocs[i][p]
        check(k == 2 and sym["st_shndx"] == fn[3], "PC32 to this function")
        labels.append(start + sym["st_value"] + add - p)
    return labels


def tables(t, groups):
    # At a group's beginning, the first signed word plus its VA is its first arm.
    first = {labels[0] for labels in groups.values()}
    possible = collections.defaultdict(list)
    base, off, n, _ = t.sec[".rodata"]
    for index, (delta,) in enumerate(struct.iter_unpack("<i", t.raw[off:off+n])):
        addr = base + 4*index
        if addr + delta in first:
            possible[addr+delta].append(addr)
    result = {}
    for start, labels in groups.items():
        hits = []
        for addr in possible[labels[0]]:
            raw = struct.pack(f"<{len(labels)}i", *(v-addr for v in labels))
            if contains(t, ".rodata", addr, len(raw)) and t.read(addr, len(raw)) == raw:
                hits.append((addr, raw))
        (addr, raw), = hits
        check(raw != t.read(addr+4, len(raw)), "shifted table")
        for j in range(0, len(raw), 4):
            bad = bytearray(raw)
            bad[j] ^= 1
            check(bad != t.read(addr, len(raw)), "arm corruption")
        result[start] = dict(address=hex(addr), words=len(labels), sha256=sha(raw))
    return result


def rebuild(root, t, node, frames, prior):
    deps = root / "x86_64-unknown-linux-gnu/release/deps"
    methods = [(name, body) for p in deps.glob("alt_state_decode_bin-*.serde_core-*.rcgu.o.rcgu.o")
               for name, body, rel, _, _ in vis["Obj"](p).funcs
               if "10serde_core2deReNt" in name and name.endswith("8Expected3fmt") and not rel]
    (method, code), = methods
    same = [hex(a) for a in t.bylen[len(code)] if t.read(a, len(code)) == code]
    check(hex(FMT) in same and len(code) == 23, "Expected fmt")
    records, groups, descriptors = {}, {}, {}
    boundaries = {}
    dis = Cs(CS_ARCH_X86, CS_MODE_64)
    wants = {prior[a]["body_sha256"]: (a,b) for a,b in PAIRS}
    for path in vis["objects"](deps, "alt_state_decode"):
        obj = vis["Obj"](path)
        for fn in obj.funcs:
            name, raw, rel, sec, offset = fn
            digest = sha(raw)
            if digest not in wants:
                continue
            sym, = obj.st.get_symbol_by_name(name)
            check(not offset and sym["st_size"] == len(raw) == obj.sections[sec].data_size, "STT_FUNC")
            function = (obj.st.elffile, obj.st, sym, obj.sections[sec])
            fields = [dict(offset=p, type=k, addend=a) for p,k,_,a in rel]
            for start in wants[digest]:
                frame, old = frames[start], prior[start]
                check(frame["end"] == old["end"] == start+len(raw) and start not in records, "FDE")
                check(old["body_sha256"] == digest and fields == old["relocations"], "compiler input")
                insns = list(dis.disasm_lite(raw, start))
                check(sum(size for _,size,_,_ in insns) == len(raw), "instruction coverage")
                boundaries[start] = {address for address,_,_,_ in insns}
                target = t.read(start, len(raw))
                check(sha(target) == old["target_body_sha256"], "target")
                counts, bad, _ = vis["operand_check"](t, obj, fn, start)
                check(not bad and dict(counts) == old["operands"], "prior operand check")
                mask = {n for p,_,_,_ in rel for n in range(p,p+4)}
                check(len(mask) == 4*len(rel) and all(raw[x] == 0 for x in mask), "RELA fields")
                check(all(x == y or i in mask for i,(x,y) in enumerate(zip(raw,target,strict=True))), "code")
                edges, tables_at = [], []
                for p, kind, ref, add in rel:
                    i = ref["st_shndx"]
                    if not isinstance(i, int) or obj.sections[i]["sh_flags"] & 4 or i not in obj.relocs:
                        continue
                    check(kind == 2 and ref["st_value"] == 0, "data PC32")
                    if obj.sections[i]["sh_flags"] & 1:
                        check(add == -4, "descriptor start")
                        addr = start + p + 4 + struct.unpack_from("<i", target, p)[0]
                        desc = descriptor(t, obj, i, addr, method)
                        if hex(addr) not in descriptors:
                            corrupt_descriptor(t, obj, i, addr, method)
                        check(descriptors.setdefault(hex(addr), desc) == desc, "shared descriptor")
                        edges.append([p, hex(addr)])
                    else:
                        labels = jump_data(obj, fn, i, start)
                        check(groups.setdefault(start, labels) == labels, "one table group")
                        tables_at.append([p, add+4])
                check(len(edges) == counts["relocated-data"] and len(tables_at) == counts["jump-table"], "all edges")
                records[start] = dict(frame=frame, symbol=old["symbol"], object_sha256=digest,
                                      target_sha256=sha(target), raw_equal=sum(x==y for x,y in zip(raw,target)),
                                      fields=len(rel), descriptors=edges, tables=tables_at,
                                      unwind=lib["cfi"](node,frame,function))
    check(records.keys() == groups.keys() == prior.keys(), "all decoder copies")
    found = tables(t, groups)
    for start, r in records.items():
        labels, group = groups[start], found[start]
        r["group"] = group
        offsets = [o for _,o in r["tables"]]
        check(min(offsets) == 0, "table starts")
        for p, o in r["tables"]:
            addr = int(group["address"],16)+o
            expected = struct.pack("<i",addr-start-p-4)
            check(t.read(start+p,4) == expected, "predicted PC32")
            end = min((x for x in offsets if x > o), default=4*len(labels))
            check(o % 4 == 0 and o < end <= 4*len(labels), "table extent")
            check(all(v+o in boundaries[start] for v in labels[o//4:end//4]), "arm boundary")
            check(t.read(start+p,4) != struct.pack("<i",addr-start-p), "wrong addend")
    check(len(descriptors) == 28 and len({g["address"] for g in found.values()}) == 14, "distinct data")
    for left, right in PAIRS:
        x, y = records[left], records[right]
        check(x["tables"] == y["tables"] and x["unwind"]["lsda"] == y["unwind"]["lsda"], "twin layout")
        for (p, u), (q, v) in zip(x["descriptors"], y["descriptors"], strict=True):
            check(p == q and u != v and descriptors[u]["role"] == descriptors[v]["role"], "twin references")
    return dict(method=method, method_bytes=code.hex(), identical_fmt_bodies=same,
                descriptors=descriptors, records=[records[k] for k in sorted(records)])


def main():
    check(__debug__, "census requires assertions")
    t, node = vis["Target"](), lib["Node"]()
    check(sha(t.raw) == lib["NODE"] == vis["SHA"], "node #115")
    roots = [Path(s).resolve() for s in sys.argv[1:3]]
    check(len(set(roots)) == 2, "separate build directories")
    starts = {a for pair in PAIRS for a in pair}
    prior = {r["start"]:r for r in json.loads((BASE/"census.json").read_bytes())["windows"] if r["start"] in starts}
    frames = {f["start"]:f for f in lib["eh_frame_records"](t.raw)[1] if f["start"] in starts}
    a,b = [rebuild(root,t,node,frames,prior) for root in roots]
    check(a == b, "two builds")
    a.update(node=lib["NODE"], lock=sha((BASE/"harness/Cargo.lock").read_bytes()))
    text = json.dumps(a, sort_keys=True, indent=1)+"\n"
    if sys.argv[3:] == ["--write"]:
        (HERE/"records.json").write_text(text)
    check((HERE/"records.json").read_text() == text, "record drift")
    print("RE-008 #3928 Linux #115", a["node"])
    print("start length raw_equal fields descriptors tables words LSDA CFI_extra_nops")
    for r in a["records"]:
        f = r["frame"]
        print(hex(f["start"]), f["end"]-f["start"], r["raw_equal"], r["fields"], len(r["descriptors"]),
              len(r["tables"]), r["group"]["words"], len(r["unwind"]["lsda"])//2, r["unwind"]["extra_nops"])
    print("Two builds, unique groups, shifted and corrupted tables rejected")
    print("All arm destinations on instruction boundaries. Wrong addends, mutated records and redirected slots rejected.")
    print("Distinct descriptors", len(a["descriptors"]), "fmt candidates", a["identical_fmt_bodies"])


if __name__ == "__main__":
    main()
