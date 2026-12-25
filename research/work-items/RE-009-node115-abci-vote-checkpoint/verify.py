"""Static replay of the #115 Exchange vote fields. Never starts either ELF."""
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


samples = load("vote_samples", HERE / "fixtures.py")
v = load("checkpoint", HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py")
X, H, require = v.X, v.H, v.require

# Arm, address of lea rdi,[rsp+0xb38], reader call, reader,
# final stack destination, size, named field writer.
SLOTS = {
    32: (0x2FD8FA3, 0x2FD8FC2, 0x2FD8FD2, 0x2F7B110, 0x790, 56, 0x56784C0),
    39: (0x2FD913B, 0x2FD9151, 0x2FD915E, 0x30BF1B0, 0x518, 72, 0x56738F0),
    56: (0x2FD7C6B, 0x2FD7C83, 0x2FD7C90, 0x32FD620, 0x2D80, 184, 0x56787B0),
    57: (0x2FD925A, 0x2FD9272, 0x2FD927F, 0x33B2A30, 0x2E38, 184, 0x56778E0),
}
# References used for unknown-variant errors. Each table element is a
# relocated string pointer and a length. The order is tested on actual values.
TABLES = {
    "global": (0x468FBD0, 0x468FFE6, 0x6491FA8, 114),
    "val": (0x46959C0, 0x46959EB, 0x6492B88, 7),
    "out": (0x445BBC0, 0x445BE64, 0x648B0C8, 13),
}


def tsv(header, rows):
    return ("\t".join(header) + "\n" + "".join(
        "\t".join(map(str, row)) + "\n" for row in rows
    )).encode()


def bindings(im):
    def raw(pc, size):
        off = im.offset(pc)
        return im.blob[off:off + size]

    def reference(pc, size):
        return pc + size + struct.unpack_from("<i", raw(pc, size), size - 4)[0]

    v.check_fields(im)
    rows = []
    for i, (arm, lea, call, callee, at, size, writer) in SLOTS.items():
        key = v.EXCHANGE[i]
        table = 0x655820
        require(table + struct.unpack("<i", raw(table + 4 * i, 4))[0] == arm, "field table")
        require(im.fde(arm)[0] == im.fde(call)[0] == 0x2FD7260, "dispatch owner")
        require(raw(lea, 8) == H("488dbc24380b0000"), "scratch address")
        require(raw(call, 1) == H("e8") and reference(call, 5) == callee, "reader call")
        im.exact_fde(callee)
        im.exact_fde(writer)
        for layout in ("compact", "expanded"):
            site, op = key[layout]["value_call"]
            require(op.startswith("e8") and reference(int(site, 16), 5) == writer, "writer call")
            rows.append([
                i, key["key"], hex(arm), hex(lea), raw(lea, call + 5 - lea).hex(), hex(callee),
                hex(at), size, layout, site, op, hex(v.offset(im, key, layout)), hex(writer),
            ])
    tags = []
    cases = [name for name, _ in samples.actions(v)]
    for family, (owner, lea, table, count) in TABLES.items():
        require(im.fde(lea)[0] == owner and raw(lea, 3) == H("488d0d"), "tag reference")
        require(reference(lea, 7) == table, "tag table")
        names = []
        for index in range(count):
            loc = table + 16 * index
            ptr = im.relative()[loc]
            length = int.from_bytes(raw(loc + 8, 8), "little")
            name = raw(ptr, length).decode("ascii")
            names.append(family + "-" + name)
            tags.append([family, index, hex(lea), hex(loc), hex(ptr), length, name])
        require([key for key in cases if key.startswith(family + "-")] == names, family)
    return {
        "bindings.tsv": tsv(
            "index key arm setup setup_hex reader final_stack bytes layout call call_hex source writer".split(),
            rows,
        ),
        "tags.tsv": tsv("family index lea pointer_slot text_va length tag".split(), tags),
    }


def make_reader(im):
    v.trackers._psllq(im)
    v.thread_state(im)
    v.emulate.READERS.update({i: data[3] for i, data in SLOTS.items()})
    reader = v.maps.Reader(im)
    # These imports can be loaded into registers before the call, e.g.
    # 0x376b2c4..0x376b358 (memcpy), 0x364fdc0..0x364fe26 (memmove).
    class Copies(reader._machine):
        def __init__(m, *a, **kw):
            super().__init__(*a, **kw)
            libc = v.emulate.base.LIBC
            for slot, name in ((0x64DF508, "memcpy"), (0x64DF568, "memmove")):
                require(reader.syms[slot] == name, "GOT import")
                target = 0x7600002000 + 16 * list(libc).index(name)
                m.memory.statics[slot] = target
                m.slots[target] = libc[name]

    reader._machine = Copies
    return reader


def visit(reader, i, raw):
    # The one-entry harness places MapAccess at buffer + 4096.
    name = v.EXCHANGE[i]["key"]
    require(len(v.s(name)) + len(raw) < 4096, "fixture size")
    res = v.read(reader, "exchange", i, raw)
    arm, _, call, callee, *_ = SLOTS[i]
    require(res.arm == arm and (call, callee) in res.calls, f"wrong reader {name}")
    return res


def emitted(reader, i, raw, name):
    _, _, _, _, at, size, writer = SLOTS[i]
    res = visit(reader, i, raw)
    require(res.status == "accepted" and not res.left, f"{name} {res.status} left {res.left}")
    memory = res.m.memory
    material = memory.bytes_at(res.frame + 0xB38, size)
    require(memory.bytes_at(res.frame + at, size) == material, f"{name} stack copy")
    require(res.m.heap.next < X.HEAP_BASE + 0x170000, f"{name} allocation bounds")
    if name == "populated" and i in (56, 57):
        # Vector header at +0x48. qrs[0].a has a 96-byte entry with the
        # two little-endian words at +0x18, +0x38 and v at +0x58.
        qrs = int.from_bytes(material[0x50:0x58], "little")
        sigs = memory.read(qrs + 16, 8)
        require(memory.read(qrs, 8) == 7 and memory.read(qrs + 32, 8) == 1, "qrs row")
        require(memory.bytes_at(sigs, 20) == bytes([2]) * 20, "address")
        require(memory.read(sigs + 24, 32) == 10 and memory.read(sigs + 56, 32) == 0x1234,
                "signature word order")
        require(memory.read(sigs + 88, 1) == 0, "signature byte")

    key = "exchange", i
    header = v.s(v.EXCHANGE[i]["key"])
    outputs = []
    for layout in ("compact", "expanded"):
        trace = []
        frame = v.write_frame(reader, {key: material}, memory, layout, trace)
        row, = [x for x in trace if (x["scope"], x["index"]) == key]
        start, end = row["begin"], row["end"]
        require(row["target"] == hex(writer) and start < end, "field writer")
        require(frame[start - len(header):start] == header, "named field key")
        outputs.append(frame[start:end])
    require(outputs[0] == outputs[1], name + " writer disagreement")
    return outputs[0]


def roundtrip(reader, i, raw, name):
    data = emitted(reader, i, raw, name)
    require(emitted(reader, i, data, name + " readback") == data, name + " readback")
    return data


def main():
    require(X.SHA256 == SHA, "node release")
    im = X.load_image()
    files = bindings(im)
    reader = make_reader(im)
    print("RE-009 #3923 Linux x86-64 node #115", SHA)
    print("Exchange 0x2fd7260, compact 0x5480950 and expanded 0x5481900")
    rows, variants, refused = [], [], []

    def reject(name, i, raw):
        err = visit(reader, i, raw)
        require(err.status in ("rejected", "returned") and err.error is not None,
                f"{name} expected refusal, got {err.status}")
        refused.append([name, i, raw.hex(), err.status, err.error[0], err.left])

    examples = samples.values(v)
    for name, values in examples.items():
        require(set(values) == set(SLOTS), "fixture slots")
        for i, raw in values.items():
            data = roundtrip(reader, i, raw, name)
            require(raw != data, "uncanonicalized input")
            bad = H("c3")
            reject(name + "-" + str(i), i, bad)
            files[f"{name}-{i}.rmp"] = data
            rows.append([name, "exchange", i, v.EXCHANGE[i]["key"], raw.hex(), data.hex(), bad.hex()])
            print(name, i, len(raw), "->", len(data), hashlib.sha256(data).hexdigest())
    for i in SLOTS:
        require(files[f"populated-{i}.rmp"] != files[f"alternate-{i}.rmp"], "distinct values")
    for name, i, raw in samples.controls(v, examples):
        reject(name, i, raw)
    for name, i, raw in samples.variants(v):
        data = roundtrip(reader, i, raw, name)
        variants.append([name, i, raw.hex(), data.hex()])
    for name, raw, fail in samples.boundaries(v):
        if fail:
            reject(name, 32, raw)
        else:
            data = roundtrip(reader, 32, raw, name)
            variants.append([name, 32, raw.hex(), data.hex()])
    for name, i, raw in samples.corrupt_named(v, files, variants):
        reject(name, i, raw)
    files["replay.tsv"] = tsv("fixture scope index key input encoded refused".split(), rows)
    files["variants.tsv"] = tsv("fixture index input encoded".split(), variants)
    files["refused.tsv"] = tsv("fixture index input status error_tag bytes_left".split(), refused)
    for filename, data in files.items():
        path = HERE / filename
        if "--write" in sys.argv:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename + " differs")
    total = len(rows) + len(variants)
    print(f"{len(rows)} main + {len(variants)} other values, {total * 2} successful reads, "
          f"{total * 4} named writer passes, {len(refused)} refusals")
    print("114 global, 7 validator, 13 outcome tags. Synthetic child values only. No ELF execution.")


if __name__ == "__main__":
    main()
