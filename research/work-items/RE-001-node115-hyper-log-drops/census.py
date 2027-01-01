"""RE-001 #3929. Hyper cleanup and log4rs error formatter."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-hyper-log-drops-"
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"research/work-items/RE-002-node115-json-l1map-pair-seq")]
from compare import Target, SHA, require
from byte_progress import compare
import unwind_compare_115 as unwind

FMT, CLIENT, FUT, TLS = 0x1584bf0, 0x15db5a0, 0x16cd3a0, 0x16f2900
NAME = "w6_log4rs_chrono_hyper16"
LARGE = "aed0389d00a91277"
INLINE = "15192215f0111d14"
SPECS = {
    FMT: (LARGE, 30, "3fmt17hd5ccd57aea30296dE", 448, "reference Debug, log4rs config error",
          [0x467d18, 0x4684a8, 0x4684f4, 0x4684d0, 0x4684e3, 0x4684bd, 0x46e7c4,
           0x1500860, 0x46e7c5, 0x64078f8, 0x1500860, 0x46e7c2, 0x46e84d]),
    CLIENT: (LARGE, 15, "ptr172drop_in_place", 255, "drop Result<Response<Body>, ClientError<Body>>",
             [0x15dfb80, 0x15dfa60, 0x64df4a0, 0x64df4a0, 0x15e7680, 0x64df4a0,
              0x63f0a50, 0x15dd410, 0x63f0a50, 0x64df4c0]),
    FUT: (INLINE, 4, "ptr1986drop_in_place", 132, "drop IntoFuture for Hyper send_request_retryable",
          [0x16cdd30, 0x16cdd30, 0x16cd580]),
    TLS: (INLINE, 1, "ptr200drop_in_place", 324, "drop Hyper Builder handshake for MaybeHttpsStream<TcpStream>",
          [0x16f22f0, 0x64dfde0, 0x16f2b70, 0x64dfe08, 0x64dfe08, 0x64dfe68, 0x64dfe70, 0x16f3e80,
           0x16f5000, 0x16f2b70, 0x64df4c0, 0x16f1d30, 0x64dfe08, 0x63f0a50, 0x64df4c0])
}
GOT = {0x64df4a0: (0x635de30, "_rjem_sdallocx"), 0x64df4c0: (0x1680cab, "panic_in_cleanup"),
       0x64dfde0: (0x2e8a590, "drop_slow"), 0x64dfe08: (0x2e8a740, "drop_slow")}


def sha(b):
    return sha256(b).hexdigest()


def dest(b, a, i):
    if i < 0 or i + 4 > len(b):
        raise ValueError('truncated rel32 operand')
    return a+i+4+struct.unpack_from("<i", b, i)[0]


def context(t):
    require([k for k, r in t.rela.items() if r == (8, 0, FMT)] == [0x63fe710]
            and t.read(0x63fe6f8, 24) == struct.pack("<QQQ", 0, 8, 8), "reference Debug table")
    calls = []
    for start, end, to, sites in [
            (0x15ceef0, 0x15cf06e, CLIENT, (0x15cf043, 0x15cf05b)),
            (0x16d7460, 0x16d7632, FUT, (0x16d7537,)),
            (0x16d7870, 0x16d79bd, FUT, (0x16d78f8,)),
            (0x16f7ec0, 0x16fab12, TLS, (0x16f9ac5, 0x16faa5b))]:
        require(t.fde[start] == end, "caller bound")
        for pc in sites:
            b = t.read(pc-8, 13)
            require(start <= pc < end-4 and b[8] == 232 and dest(b, pc-8, 9) == to, "caller")
            calls.append(dict(start=start, end=end, pc=pc, bytes_from_pc_minus_8=b.hex(), destination=to))
    return calls


def data(t, o, core, idx, pos, to, sc):
    _, _, sec, start, size = o.syms[idx]
    if pos == 24:
        table = []
        for i, (kind, j, addend) in sorted(o.relocations(sec).items()):
            branch = struct.unpack("<i", t.read(to+i, 4))[0]
            require(kind == 2 and o.syms[j][2] == sc and branch+to == FMT+addend-i
                    and FMT <= to+branch < t.fde[FMT], "switch")
            table.append(to+branch)
        require(len(table) == 5, "five cases")
        return table
    if sec:
        text = o.section(sec)
        require(text in (b"DuplicateAppenderName", b"NonexistentAppender", b"DuplicateLoggerName",
                         b"InvalidLoggerName", b"__Extensible"), "log4rs variant")
    else:
        (_, _, s, off, n), = [r for r in core.syms if r[2] and r[4] and core.text(r[0]) == o.symbol(idx)]
        text = core.section(s)[off:off+n]
        if to == 0x64078f8:
            slots = []
            require(text == t.read(to, 48), "PadAdapter")
            for i, (kind, j, add) in sorted(core.relocations(s).items()):
                name = core.symbol(j)
                r = t.rela[to+i]
                require((kind, add) == (1, 0) and "PadAdapter" in name and r[:2] == (8, 0)
                        and r[2] in t.fde, "Write table")
                slots.append([i, name, r[2]])
            require([x[2] for x in slots] == [0x1686bd0, 0x1686b70, 0x168aa10], "methods")
            return slots
    require(text and t.read(to, len(text)) == text, "literal")
    return text.decode()


def analyze(d, t, image):
    deps = d/"release/deps"
    cp, = deps.glob(f"{NAME}-{LARGE}.core-*.rcgu.o")
    core = unwind.Object(cp.read_bytes())
    rows = []
    offset = 0
    for a, (build, unit, token, length, label, expected) in SPECS.items():
        p, = deps.glob(f"{NAME}-{build}.{NAME}.*-cgu.{unit:02}.rcgu.o")
        o = unwind.Object(p.read_bytes())
        (names, sc, off, n), = [r for r in o.functions() if token in r[0][0] and r[3] == length]
        require(not off and n == t.fde[a]-a, "function bounds")
        code, spans = o.body(sc, off, n)
        raw = t.read(a, n)
        masks, refs = [], []
        for i, (kind, idx, addend) in sorted(o.relocations(sc).items()):
            to = dest(raw, a, i)
            name = o.symbol(idx)
            require(addend == -4 and kind in (2, 4, 9), "RELA")
            binding = dict(offset=i, symbol=name, destination=to)
            if kind == 2:
                require(a == FMT, "formatter data")
                binding["data"] = data(t, o, core, idx, i, to, sc)
            elif kind == 4:
                require((to == 0x63f0a50 and name == "_Unwind_Resume") or to in t.fde, "direct target")
            elif to in GOT:
                helper, marker = GOT[to]
                require(t.rela[to] == (8, 0, helper) and helper in t.fde and marker in name, "GOT helper")
                binding["target"] = helper
            else:
                k, j, h = t.rela[to]
                require((k, h) == (6, 0) and t.dyn(j) == name and name in ("SSL_free", "BIO_meth_free"),
                        "dynamic import")
            refs.append(binding)
            masks.append(dict(offset=i, width=4, kind=kind, addend=addend))
        require(spans == tuple((r["offset"], 4) for r in refs) and [r["destination"] for r in refs] == expected,
                "operand sequence")
        metrics = compare(code, raw, masks)
        require(metrics["relocation_qualified"], "comparison")
        for i in range(n):
            bad = bytearray(raw)
            bad[i] ^= 1
            changed = [dest(bad, a, r["offset"]) for r in refs] != expected
            require(compare(code, bad, masks)["relocation_qualified"] == changed, "byte control")
        f, g = o.frame(sc, 0), image.frame(a)
        require(unwind.cause(f, g) == "equal" and unwind.cause(dict(f, range=n-1), g) == "range", "FDE")
        rows.append(dict(start=a, end=a+n, symbol=names[0], cgu=p.name, source_offset=offset,
                         compiler_hex=code.hex(), target_hex=raw.hex(), source_body_sha256=sha(code),
                         target_body_sha256=sha(raw), relocations=masks, references=refs, comparison=metrics,
                         cie=g["cie"].hex(), cfa=g["cfa"].hex(), lsda=(g["lsda"] or b"").hex()))
        offset += n
    return rows


# Compared here as controls. node115-hhinst-15db5a0 and node115-hhinst-16cd3a0 hold these windows.
REGISTERED_ELSEWHERE = {0x15db5a0, 0x16cd3a0}


def build_delta(records, bodies_sha, census_sha):
    src = (HERE/"bodies.bin").relative_to(ROOT).as_posix()
    ev = (HERE/"census.json").relative_to(ROOT).as_posix()
    require([r["start"] for r in records] == list(SPECS), "set")
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        require(r["comparison"]["relocation_qualified"], "comparison")
        if a in REGISTERED_ELSEWHERE:
            continue
        windows.append(dict(id=WINDOW_PREFIX+f"{a:x}", target="node115", component="foundation",
                            dependency="rust-core", source_kind="Rust ThinLTO object",
                            label=f"core {SPECS[a][4]} ({a:#x})",
                            boundary_basis="Whole FDE, STT_FUNC and unwind comparison with call or vtable xrefs",
                            start=a, end=r["end"], target_body_sha256=r["target_body_sha256"], evidence=ev,
                            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                                        length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "different builds")
    t = Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    rows = analyze(args.first, t, image)
    require(rows == analyze(args.second, t, image), "two builds")
    doc = dict(target_sha256=SHA, records=rows, callers=context(t))
    print("node115", SHA, "two builds identical")
    for r in rows:
        print(hex(r["start"]), r["comparison"])
    for name, data in [("bodies.bin", b"".join(bytes.fromhex(r["compiler_hex"]) for r in rows)),
                       ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, sha(data))
