"""Replay synthetic local SST lookups independently of the native writer and reader."""
from collections import Counter
from pathlib import Path
from struct import pack, unpack_from
from bisect import bisect_left
import sys

HERE = Path(__file__).resolve().parent
PRIOR = Path("research/work-items/RE-009-i3910-dicttable44")
sys.path.insert(0, str(PRIOR))
from fixtures44 import digest, require, checksum, vi, handle, parts, entries, SEQ, PROP

RANGE = b"rocksdb.range_del"
EXT = b"rocksdb.external_sst_file.version"
MAX_SEQ = (1 << 56) - 1
SEEK = 22
KEYS = (b"", b"a", b"b", b"b\0", b"bb", b"c", b"d", b"e", b"f", b"g", b"z", b"\x80", b"\xff")


def hx(x):
    return x.hex().upper() or "-"


def seq(x):
    return "-" if x is None else str(x)


def trailer(k):
    require(len(k) >= 8, "internal key")
    return k[:-8], -int.from_bytes(k[-8:], "little")


def order(row):
    k,n,t,_ = row
    return k,-((n << 8) | t)


def block(b, kind, delta=False, user=False):
    """Default data/restart scheme. Every index entry in these files is a restart."""
    count = unpack_from("<I", b, len(b)-4)[0]
    end = len(b)-4*(count+1)
    require(count and end > 0, "restart count")
    offsets = unpack_from(f"<{count}I", b, end)
    p,prev = 0,b""
    out,starts = [],{}
    while p < end:
        pos = p
        shared,p = vi(b,p)
        n,p = vi(b,p)
        size = None
        if not delta:
            size,p = vi(b,p)
        require(shared <= len(prev) and p+n <= end, "prefix")
        starts[pos] = shared
        prev = prev[:shared] + b[p:p+n]
        p += n
        if kind == "index":
            h,q = handle(b,p,False)
            require(size is None or p+size == q, "index value length")
            p = q
            out.append(((prev,0) if user else trailer(prev),h))
        else:
            require(size is not None and p+size <= end, "value length")
            key,num = trailer(prev)
            t,number = -num & 255,-num >> 8
            v = b[p:p+size]
            p += size
            require((kind == "range" and t == 15 and key < v) or
                    (kind == "point" and (t == 1 or (t in (0,7) and not v))), "row type or bytes")
            out.append((key,number,t,v))
    require(p == end and offsets[0] == 0 and list(offsets) == sorted(set(offsets))
            and all(starts.get(i) == 0 for i in offsets), "restart offsets")
    if kind == "index":
        require(list(starts) == list(offsets), "full handles at all index restarts")
    return out


def load(id_, v, kind, effective, np, nr, data):
    if v == 0:
        require(data[-8:] == pack("<Q",0xdb4775248b80fb57) and kind == 1, "legacy footer")
        tail,hs = 48,data[-48:-8]
    else:
        require(data[-12:] == pack("<IQ",v,0x88e241b785f4cff7) and data[-53] == kind, "footer")
        tail,hs = 53,data[-52:-12]
    require(v in range(6) and kind == max(1,min(v,4)), "checksum kind")
    meta,p = handle(hs,0,False)
    index,p = handle(hs,p,False)
    require(not any(hs[p:]),"footer padding")
    extents = {}
    def read(h,what):
        body,tag,stored = parts(data,h)
        require(tag == 0 and checksum(kind,body,tag) == stored,what+" checksum")
        require(h[0] not in extents and body and
                checksum(kind,bytes([body[0]^1])+body[1:],tag) != stored and
                checksum(kind,body,tag^1) != stored, "body and tag mutants")
        extents[h[0]] = (what,len(body))
        return body
    metaindex = entries(read(meta,"metaindex"),meta[0])
    require(metaindex.keys() == ({PROP,RANGE} if nr else {PROP}),"metaindex names")
    h = {k:handle(val)[0] for k,(val,_) in metaindex.items()}
    props = {k:v for k,(v,_) in entries(read(h[PROP],"properties"),h[PROP][0]).items()}
    for k,want in {
        b"comparator":b"leveldb.BytewiseComparator", b"compression":b"NoCompression",
        b"creating.host.identity":b"synthetic-sst-host-000115",
        b"creating.db.identity":b"synthetic-visibility-115",
        b"creating.session.identity":b"000000US000000000037",
        b"block.based.table.index.type":bytes(4),
        b"index.value.is.delta.encoded":bytes([v >= 4]),
    }.items():
        require(props[b"rocksdb."+k] == want,"property "+repr(k))
    user = id_ in ("packed","global","assigned","zero")
    require(props[b"rocksdb.index.key.is.user.key"] == bytes([user]), "index key flag")
    largest = {"assigned":41,"zero":0}.get(id_, MAX_SEQ)
    stored = None
    if effective is None:
        require(SEQ not in props and EXT not in props, "no override")
    else:
        require(props[EXT] == pack("<I",2) and len(props[SEQ]) == 8, "external version")
        stored = int.from_bytes(props[SEQ],"little")
        require(stored <= MAX_SEQ and effective == (stored if largest == MAX_SEQ else largest)
                and (largest == MAX_SEQ or stored == 0), "effective external sequence")
    ranges = block(read(h[RANGE],"range"),"range") if nr else []
    separators = block(read(index,"index"),"index",v >= 4,user)
    blocks,points = [],[]
    for sep,hdata in separators:
        rows = block(read(hdata,"point"),"point")
        blocks.append((sep,hdata[0],rows))
        points.extend(rows)
    require((len(points),len(ranges)) == (np,nr), "table counts")
    for rows in (points,ranges):
        require(all(order(x) < order(y) for x,y in zip(rows,rows[1:])), "internal row order")
    require(effective is None or all(n == 0 for _,n,_,_ in points+ranges), "external source trailers")
    for i,(sep,_,rows) in enumerate(blocks):
        def index_key(row):
            return (row[0],0) if user else order(row)
        require(index_key(rows[-1]) <= sep and (i+1 == len(blocks) or
                sep < index_key(blocks[i+1][2][0])), "separator order")
    for name,num in [(b"num.entries",np+nr),(b"num.range-deletions",nr),
                     (b"num.data.blocks",len(blocks)),(b"data.size",index[0])]:
        value = props[b"rocksdb."+name]
        require(vi(value,0) == (num,len(value)), "numeric property "+repr(name))
    end = 0
    for start,(_,n) in sorted(extents.items()):
        require(start == end,"block gap or overlap")
        end += n+5
    require(end == len(data)-tail, "footer boundary")
    return stored,largest,user,blocks,points,ranges,extents


def replay(folder=HERE, ties=False, limits=False):
    manifests,controls,all_cases = {},Counter(),Counter()
    queries,rows,observations = [],[],[]
    fixture_dir = folder.parent if limits else folder
    for line in (fixture_dir/"fixtures.txt").read_text().splitlines():
        op,id_,v,kind,g,np,nr,hxdata = line.split()
        if limits and id_ != "split5":
            continue
        require(op == "sst" and id_ not in manifests,"table identity")
        data = bytes.fromhex(hxdata)
        global_seq = None if g == "-" else int(g)
        config = id_,int(v),int(kind),global_seq,int(np),int(nr)
        stored,largest,user,blocks,points,ranges,extents = load(*config,data)
        for offset,(what,n) in extents.items():
            corrupt = bytearray(data)
            corrupt[offset+n+1] ^= 1
            try:
                load(*config,bytes(corrupt))
            except ValueError as ex:
                require(str(ex) == what+" checksum", "checksum rejection reason")
            else:
                raise ValueError("accepted corrupt "+what)
            controls["bad_checksum_"+what] += 1
        for key,number,t,val in points+ranges:
            rows.append(f"row {id_} {hx(key)} {number} {t} {hx(val)}")
        def effective(n):
            return n if global_seq is None else global_seq
        totals = Counter()
        for key in KEYS:
            intervals = [(k,effective(n),v) for k,n,t,v in ranges]
            covers = [n for k,n,v in intervals if k <= key < v]
            versions = [(effective(n),t,val) for k,n,t,val in points if k == key]
            boundaries = covers + [n for n,_,_ in versions]
            snapshots = {0,MAX_SEQ,*boundaries,*(n-1 for n in boundaries if n)}
            for snapshot in sorted(snapshots):
                def seek(override_index=False, one_block=False, seek_tag=SEEK):
                    needle = key,-((snapshot << 8) | seek_tag)
                    index_keys = [((k,-((effective(-num >> 8) << 8) | (-num & 255)))
                                   if override_index and not user else (k,num)) for (k,num),_,_ in blocks]
                    start = bisect_left(index_keys,(key,0) if user else needle)
                    reads = []
                    for _,pos,b in blocks[start:]:
                        reads.append(pos)
                        for k,n,t,val in b:
                            n = effective(n)
                            if order((k,n,t,val)) >= needle:
                                return (n,t,val) if k == key else None,reads,1
                        if one_block:break
                    return None,reads,0
                found,reads,save = seek()
                # An order-independent scan checks the physical lookup and the separator choices.
                gold = max((r for r in versions if r[0] <= snapshot),default=None)
                require(found == gold, "index vs scan "+repr((id_,key,snapshot)))
                ceiling = MAX_SEQ if limits else snapshot
                cover = max((n for n in covers if n <= ceiling),default=0)
                if found is None:
                    n,t,value,vis,plain,final = None,None,b"",None,"miss","miss"
                else:
                    n,t,value = found
                    plain = "hit" if t == 1 else "deleted"
                    final = "deleted" if cover > n else plain
                    vis = max(n,cover)
                    totals["type_"+str(t)] += 1
                    totals["empty_hit"] += final == "hit" and not value
                    totals["point_suppressed"] += plain == "hit" and final == "deleted"
                    totals["deleted_seq_advanced"] += plain == "deleted" and vis > n
                    controls["cover_ge_instead_of_gt"] += bool(cover and n == cover and t == 1)
                totals[final] += 1
                totals["cover"] += bool(cover)
                totals["saves"] += save
                totals["multiple"] += len(reads)>1
                totals["queries"] += 1
                if ties:
                    by_seq = [v for v in versions if v[0] == n]
                    controls["ascending_type"] += bool(by_seq and min(by_seq) != found)
                controls["cover_only_as_deleted"] += bool(found is None and cover)
                controls["end_inclusive"] += max((n for k,n,v in intervals if k <= key <= v and
                                                  n <= ceiling),default=0) != cover
                controls["ignore_range_snapshot"] += max(covers,default=0) != cover
                controls["ignore_point_snapshot"] += max(versions,default=None) != found
                controls["override_index"] += seek(override_index=True)[1] != reads
                controls["first_block_only"] += seek(one_block=True)[1] != reads
                controls["seek_type_zero"] += seek(seek_tag=0)[0] != found
                offsets = ",".join(map(str,reads)) or "-"
                reply = hx(value) if final == "hit" else "-"
                queries.append(f"query {id_} {hx(key)} {snapshot} {plain} {seq(n)} {seq(t)} "
                               f"{hx(value)} {cover} {final} {seq(vis)} {reply} {offsets}")
        observations.append(f"{id_} bytes {len(data)} data {len(blocks)} internal {int(not user)} "
            f"global {g} stored {seq(stored)} largest {largest} "+" ".join(
                f"{name} {totals[name]}" for name in ("hit","deleted","miss","cover","saves","multiple")))
        manifests[id_] = dict(sha256=digest(data),size=len(data),stored=stored,largest=largest,
                              effective=global_seq,internal=not user,results=totals,
                              extents=[[k,w,n] for k,(w,n) in sorted(extents.items())],
                              separators=[[hx(k),-num,off] for (k,num),off,_ in blocks])
        all_cases.update(totals)
    if limits:
        require(manifests.keys() == {"split5"} and len(queries) == 72, "split coverage")
        regular = [l.split() for l in (fixture_dir/"lookups.txt").read_text().splitlines() if " split5 " in l]
        require(len(regular) == 72,"split pair count")
        for a,b in zip(regular,(x.split() for x in queries)):
            require(a[:8] == b[:8] and a[12] == b[12], "unchanged points and offsets")
            controls["cover_change"] += a[8] != b[8]
            controls["hit_to_deleted"] += a[9] == "hit" and b[9] == "deleted"
        require(controls["cover_change"] == 31 and controls["hit_to_deleted"] == 12, "split limit")
    elif ties:
        require(manifests.keys() == {"ties","ties0"} and len(queries) == 72 and
                controls["ascending_type"] > 0, "tie coverage")
    else:
        require(len(manifests) == 12 and len(queries) == 707 and min(controls.values()) > 0, "coverage")
    for fname,expected in [("rows.txt",rows),("lookups.txt",queries),("observations.log",observations)]:
        if limits and fname == "rows.txt":
            actual = [x for x in (fixture_dir/fname).read_text().splitlines() if " split5 " in x]
        else:
            actual = (folder/fname).read_text().splitlines()
        require(len(actual) == len(expected),fname+" length")
        for a,b in zip(actual,expected):
            require(a == b,fname+" native "+a+" predicted "+b)
    return dict(tables=manifests,totals=all_cases,negative_cases=controls)


if __name__ == "__main__":
    data = replay()
    print(data["totals"])
    print(data["negative_cases"])
