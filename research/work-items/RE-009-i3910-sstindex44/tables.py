"""Cross-check bounded, generated SST fixtures. No database or filesystem API."""
from pathlib import Path

HERE = Path(__file__).resolve().parent


def need(ok, why):
    if not ok:
        raise ValueError(why)


def raw(t):
    return b"" if t == "-" else bytes.fromhex(t)


def little(data):
    return int.from_bytes(data, "little")


def var(data, i=0):
    n = 0
    for shift in range(0, 64, 7):
        v = data[i]
        i += 1
        n += (v & 127) << shift
        if v < 128:
            return n, i
    raise ValueError("overlong fixture varint")


def handle(data, i=0):
    start, i = var(data, i)
    n, i = var(data, i)
    return (start, n), i


def logical(file, h, want):
    start, n = h
    data = file[start:start+n]
    tag = file[start+n]
    need(start+n+5 <= len(file) and tag == want and tag in (0, 1), "payload frame")
    if tag == 0:
        return data
    # The native writer used bounded raw Snappy streams. Decode the embedded
    # bytes separately so the index and data columns cannot be swapped.
    length, i = var(data)
    need(length < 8192, "fixture output cap")
    out = bytearray()
    while i < n:
        part = data[i]
        i += 1
        kind, size = part & 3, (part >> 2) + 1
        if not kind:
            if size > 60:
                k = size - 60
                size = little(data[i:i+k]) + 1
                i += k
            out += data[i:i+size]
            i += size
        else:
            k = 1 << (kind-1)
            distance = little(data[i:i+k])
            i += k
            if kind == 1:
                distance += (part & 224) << 3
                size = ((part >> 2) & 7) + 4
            need(0 < distance <= len(out), "fixture distance")
            for _ in range(size):
                out.append(out[-distance])
        need(len(out) <= length, "fixture decoded size")
    need(i == n and len(out) == length, "truncated fixture")
    return bytes(out)


def decode(data, index=False, delta=False, first=False):
    count = little(data[-4:])
    end = len(data) - 4 * (1 + count)
    need(0 < count < 256 and end >= 0, "restart count")
    restarts = [little(data[pos:pos+4]) for pos in range(end, len(data)-4, 4)]
    need(restarts[0] == 0 and sorted(set(restarts)) == restarts, "restart list")
    i, previous, old, out = 0, b"", None, []
    while i < end:
        restart = i in restarts
        if restart:
            restarts.remove(i)
        prefix, i = var(data, i)
        n, i = var(data, i)
        if not delta:
            value_size, i = var(data, i)
        need(prefix <= len(previous) and not (restart and prefix), "bad key prefix")
        key = previous[:prefix] + data[i:i+n]
        previous = key
        i += n
        if not index:
            out.append((key, data[i:i+value_size]))
            i += value_size
            continue
        start = i
        if delta and prefix:
            change, i = var(data, i)
            h = old[0] + old[1] + 5, old[1] + ((change >> 1) ^ -(change & 1))
        else:
            h, i = handle(data, i)
        old = h
        k = b""
        if first:
            m, i = var(data, i)
            k, i = data[i:i+m], i+m
            need(len(k) >= 8, "short first key")
        need(delta or i - start == value_size, "full-value size")
        out.append((key, h, k, prefix, restart))
    need(i == end and not restarts, "entry/restart framing")
    return out


def sort_key(k, seq):
    return (k[:-8], -little(k[-8:])) if seq else (k, 0)


def queries(lines, indexes, seq, id_, rows=None):
    screens = skips = hits = multireads = 0
    for q in lines:
        user, snapshot = raw(q[0]), int(q[1])
        target = (user, -((snapshot << 8) | 0x16) if seq else 0)
        choice = next((v for v in indexes if sort_key(v[0], seq) >= target), None)
        if choice and choice[2] and user < choice[2][:-8]:
            choice = None
            skips += 1
        expected = choice[1] if choice else None
        observed = tuple(map(int, q[2:4])) if q[2] != "-" else None
        need(expected == observed, (id_, user, snapshot, expected, observed))
        screens += int(expected is None)
        if rows is None:
            continue
        selected = [r for r in rows if r[0] == user]
        value = raw(q[4])
        need(bool(value) == bool(selected), "existence")
        if selected:
            need(len(selected) == 1 and selected[0][1:] == (value, expected), "row in wrong block")
            hits += 1
        reads = [] if q[5] == "-" else list(map(int, q[5].split(",")))
        need(bool(reads) == bool(expected), "native read presence")
        if reads:
            offsets = [v[1][0] for v in indexes]
            pos = offsets.index(expected[0])
            need(reads == offsets[pos:pos+len(reads)], "native handle order")
            multireads += int(len(reads) > 1)
    return dict(queries=len(lines), no_handle=screens, skipped=skips, hits=hits, multiple=multireads)


def check_tables():
    def fields(path):
        return [row.split() for row in (HERE / path).read_text().splitlines()]

    ssts, contents, gets = map(fields, ("fixtures.txt", "entries.txt", "lookups.txt"))
    need((len(ssts), len(contents), len(gets)) == (10, 70, 415), "SST counts")
    summaries = {}
    for ident, f in enumerate(ssts, 1):
        need(f[0] == "sst" and len(f) == 12, "fixture fields")
        id_ = f[1]
        version, check, start, size, tag, seq, full, kind = map(int, f[2:10])
        buf, plain = raw(f[10]), raw(f[11])
        magic = little(buf[-8:])
        if version:
            need(magic == 0x88e241b785f4cff7 and little(buf[-12:-8]) == version and
                 buf[-53] == check, "current footer")
            handles = buf[-52:-12]
        else:
            need(magic == 0xdb4775248b80fb57 and check == 1, "legacy footer")
            handles = buf[-48:-8]
        meta, i = handle(handles)
        h, i = handle(handles, i)
        need(h == (start, size) and not any(handles[i:]), "index handle and padding")
        need(logical(buf, h, tag) == plain, "logical index")
        directory = dict(decode(logical(buf, meta, 0)))
        properties, _ = handle(directory[b"rocksdb.properties"])
        props = dict(decode(logical(buf, properties, 0)))
        need(little(props[b"rocksdb.block.based.table.index.type"]) == kind and
             var(props[b"rocksdb.index.key.is.user.key"])[0] == 1-seq and
             var(props[b"rocksdb.index.value.is.delta.encoded"])[0] == 1-full, "flags")
        need(b"synthetic-sst-host-000115" in props.values() and
             ("000000US00000000000" + "0123456789A"[ident]).encode() in props.values(),
             "synthetic host/session")
        index = decode(plain, True, not full, kind == 3)
        observed = [r for r in contents if r[1] == id_]
        need(len(index) == len(observed) == var(props[b"rocksdb.num.data.blocks"])[0], "count")
        rows, last_end, prev, gap = [], 0, 0, 0
        signs, absolute = set(), 0
        for n, (v, r) in enumerate(zip(index, observed)):
            key, data, first, shared, restart = v
            offset, length = data
            need((int(r[2]), raw(r[3]), int(r[4]), int(r[5]), raw(r[7])) ==
                 (n, key, offset, length, first), "native index bytes")
            need(last_end <= offset and offset+length+5 <= start, "handle order")
            gap += offset - last_end
            last_end = offset + length + 5
            if not full and shared:
                signs.add((length > prev) - (length < prev))
            if not full and not shared and not restart:
                absolute += 1
            prev = length
            logical_data = logical(buf, data, int(r[6]))
            need(raw(r[8]) == logical_data, "logical data")
            records = decode(logical_data)
            if kind == 3:
                need(first == records[0][0], "first internal key")
            for internal, value in records:
                user = internal[:-8]
                need(little(internal[-8:]) == 1 and len(internal) >= 8, "sequence/type")
                need(not rows or rows[-1][0] < user, "data key order")
                need(sort_key(internal if seq else user, seq) <= sort_key(key, seq), "upper")
                if n:
                    need(sort_key(index[n-1][0], seq) < sort_key(internal if seq else user, seq), "lower")
                rows.append((user, value, data))
        need(len(rows) == var(props[b"rocksdb.num.entries"])[0], "row count")
        if id_ in ("v4", "v5", "first"):
            need({-1,1} <= signs and absolute, "non-restart absolute/delta mix")
        need((gap > 0) == (id_ == "align"), "padding")
        result = queries([q[2:] for q in gets if q[1] == id_], index, seq, id_, rows)
        summaries[id_] = dict(result, blocks=len(index), index_tag=tag, padding=gap+start-last_end,
                              delta_signs=sorted(signs), nonrestart_absolute=absolute)
    for field, n in dict(queries=415, no_handle=40, skipped=20, hits=105, multiple=96).items():
        need(sum(d[field] for d in summaries.values()) == n, field)
    sequences = fields("sequences.txt")
    layout = {s[0]: list(map(int, s[1:])) for s in sequences[:9]}
    vectors = []
    for i in range(9, len(sequences), 113):
        row = sequences[i]
        need(row[0] == "index", "logical index header")
        version, first, interval, bound = map(int, row[1:5])
        index = decode(raw(row[5]), True, version >= 4, first)
        need(len(index) == 8 and interval == 3 and index[-1][1] == (bound-20,15), "index headers")
        cases = [q[1:] for q in sequences[i+1:i+113] if q[0] == "seek"]
        result = queries(cases, index, True, row[1])
        need(result["queries"] == 112, "snapshot counts")
        vectors.append([version, first, result["queries"], result["no_handle"]])
    need(len(vectors) == 8, "logical index count")
    return dict(layout=layout, files=summaries, sequence_vectors=vectors)
