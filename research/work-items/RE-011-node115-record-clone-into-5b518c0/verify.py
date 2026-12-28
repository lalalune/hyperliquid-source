#!/usr/bin/env python3
"""Static verification of node #115 [0x5b518c0, 0x5b51ab3). Never executes the node."""
import argparse, hashlib, json, os, re, struct, subprocess, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK_ITEM = "RE-011-node115-record-clone-into-5b518c0"
ELF_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, SIZE, FILE_OFF = 0x5B518C0, 0x5B51AB3, 499, 0x5B508C0
CIE_VA, CALLEE, RELOC_OFF = 0xCA6ED8, 0x5963A10, 0x1D3
HELPER = "do_reserve_and_handle"
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
FN = "clone_records_into"


def sha(b): return hashlib.sha256(b).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def elf_sections(d):
    require(d[:6] == b"\x7fELF\x02\x01", "ELF64 LE")
    shoff, = struct.unpack_from("<Q", d, 40)
    n, stri = struct.unpack_from("<HH", d, 60)
    rows = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + 64 * i) for i in range(n)]
    st = rows[stri][4]
    return [dict(name=d[st + r[0]:d.index(b"\0", st + r[0])].decode(), type=r[1], addr=r[3],
                 off=r[4], size=r[5], link=r[6], info=r[7]) for r in rows]


def portable(name):
    """Drop the path-dependent legacy mangling hash."""
    return re.sub(r"17h[0-9a-f]{16}E", "17hHASHE", name)


def uleb(b, p):
    v = s = 0
    while True:
        x = b[p]; p += 1; v |= (x & 127) << s; s += 7
        if x < 128:
            return v, p


def cfa_ops(b):
    """Decode the FDE program, dropping nop padding. Unknown opcodes fail."""
    out, p = [], 0
    while p < len(b):
        x = b[p]; p += 1; hi, lo = x & 0xC0, x & 0x3F
        if hi == 0x40: out.append(f"advance_loc {lo}")
        elif hi == 0x80:
            v, p = uleb(b, p); out.append(f"offset r{lo} cfa-{v * 8}")
        elif hi == 0xC0: out.append(f"restore r{lo}")
        elif lo == 0: pass
        elif lo in (2, 3, 4):
            w = {2: 1, 3: 2, 4: 4}[lo]
            out.append(f"advance_loc {int.from_bytes(b[p:p + w], 'little')}"); p += w
        elif lo == 0x0A: out.append("remember_state")
        elif lo == 0x0B: out.append("restore_state")
        elif lo == 0x0E:
            v, p = uleb(b, p); out.append(f"def_cfa_offset {v}")
        else: raise ValueError(f"unhandled CFA opcode {x:#x}")
    return out


def cie_aug(b, cie):
    p = cie + 9
    return b[p:b.index(b"\0", p)].decode()


def parse_fde(b, f):
    """Return (cie offset, augmentation data length, CFA ops, length field)."""
    ln, = struct.unpack_from("<I", b, f)
    cie = f + 4 - struct.unpack_from("<I", b, f + 4)[0]
    size, = struct.unpack_from("<I", b, f + 12)
    alen, p = uleb(b, f + 16)
    return cie, alen, cfa_ops(b[p + alen:f + 4 + ln]), size


def parse_object(d):
    S = elf_sections(d)
    symt = next(s for s in S if s["type"] == 2); so = S[symt["link"]]["off"]
    syms = []
    for i in range(symt["size"] // 24):
        nm, info, _, shn, val, sz = struct.unpack_from("<IBBHQQ", d, symt["off"] + 24 * i)
        name = d[so + nm:d.index(b"\0", so + nm)].decode()
        syms.append((name or (S[shn]["name"] if shn < len(S) else ""), info & 15, shn, val, sz))
    fn = [s for s in syms if s[1] == 2 and FN in s[0]]
    require(len(fn) == 1 and fn[0][3] == 0, "one complete STT_FUNC")
    name, _, idx, _, size = fn[0]
    sec = S[idx]
    require(sec["size"] == size, "function fills its section")

    def relas(target):
        for s in S:
            if s["type"] == 4 and s["info"] == target:
                for q in range(s["off"], s["off"] + s["size"], 24):
                    o, i, a = struct.unpack_from("<QQq", d, q)
                    yield o, i & 0xFFFFFFFF, i >> 32, a
    relocs = [dict(offset=o, kind=k, width=4, addend=a, symbol=portable(syms[s][0]))
              for o, k, s, a in sorted(relas(idx))]
    ei = next(i for i, s in enumerate(S) if s["name"] == ".eh_frame")
    eh = d[S[ei]["off"]:S[ei]["off"] + S[ei]["size"]]
    fdes = [o - 8 for o, k, s, a in relas(ei) if k == 2 and syms[s][2] == idx]
    require(len(fdes) == 1, "one FDE")
    cie, alen, ops, fsize = parse_fde(eh, fdes[0])
    require(fsize == size, "object FDE extent")
    return dict(symbol=portable(name), body=d[sec["off"]:sec["off"] + size], relocs=relocs, cfa=ops,
                lsda=alen != 0 or "L" in cie_aug(eh, cie))


def rebuild():
    env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
    env["CARGO_BUILD_JOBS"] = "1"
    require(subprocess.check_output(["rustc", "-V"], text=True).strip() == TOOLCHAIN, TOOLCHAIN)
    with tempfile.TemporaryDirectory() as td:
        env["CARGO_TARGET_DIR"] = td
        subprocess.run(["cargo", "rustc", "--release", "--offline", "--locked", "--lib", "--manifest-path",
                        str(HERE / "harness/Cargo.toml"), "--", "--emit=obj"], env=env, check=True,
                       capture_output=True)
        objs = list(Path(td).glob("release/deps/clone_5b518c0-*.o"))
        require(len(objs) == 1, "one object")
        return parse_object(objs[0].read_bytes())


def load_live():
    path = os.environ.get("HL_NODE_115_BIN")
    require(path and Path(path).is_file(), "missing node #115 ELF (HL_NODE_115_BIN)")
    d = Path(path).read_bytes()
    require(sha(d) == ELF_SHA, "ELF digest")
    S = {s["name"]: s for s in elf_sections(d)}
    text, eh, hdr = S[".text"], S[".eh_frame"], S[".eh_frame_hdr"]
    require(START - text["addr"] + text["off"] == FILE_OFF, "file mapping")
    require(d[hdr["off"]:hdr["off"] + 4] == b"\x01\x1b\x03\x3b", "eh_frame_hdr encoding")
    n, = struct.unpack_from("<I", d, hdr["off"] + 8)
    starts = {}
    for i, (pc, f) in enumerate(struct.iter_unpack("<ii", d[hdr["off"] + 12:hdr["off"] + 12 + 8 * n])):
        starts[hdr["addr"] + pc] = (i, hdr["addr"] + f)
    require(START in starts and CALLEE in starts, "FDE starts")
    index, fva = starts[START]
    b = d[eh["off"]:eh["off"] + eh["size"]]
    cie, alen, ops, size = parse_fde(b, fva - eh["addr"])
    code, callers, p = d[text["off"]:text["off"] + text["size"]], [], -1
    while (p := code.find(b"\xe8", p + 1)) >= 0 and p + 5 <= len(code):
        if text["addr"] + p + 5 + struct.unpack_from("<i", code, p + 1)[0] == START:
            callers.append(hex(text["addr"] + p))
    return dict(body=d[FILE_OFF:FILE_OFF + SIZE], start=START, end=START + size, cfa=ops,
                lsda=alen != 0 or "L" in cie_aug(b, cie), cie=cie + eh["addr"], fde=fva,
                fde_index=index, callers=callers)


def audit(t, o):
    require((t["start"], t["end"], t["cie"]) == (START, END, CIE_VA), "FDE extent / CIE")
    require(t["lsda"] is False and o["lsda"] is False, "NO-LSDA")
    require(t["cfa"] == o["cfa"] and len(t["cfa"]) > 0, "CFA ops")
    require(len(t["body"]) == len(o["body"]) == SIZE, "body size")
    require(len(o["relocs"]) == 1, "relocation count")
    r = o["relocs"][0]
    require((r["offset"], r["kind"], r["width"], r["addend"]) == (RELOC_OFF, 4, 4, -4), "relocation")
    require(HELPER in r["symbol"], "helper symbol")
    disp, = struct.unpack_from("<i", t["body"], RELOC_OFF)
    require(t["body"][RELOC_OFF - 1] == 0xE8 and START + RELOC_OFF + 4 + disp == CALLEE, "call target")
    raw = [i for i in range(SIZE) if t["body"][i] != o["body"][i]]
    diffs = [i for i in raw if not RELOC_OFF <= i < RELOC_OFF + 4]
    require(diffs == [], f"non-relocation diffs {diffs}")
    return dict(bytes=SIZE, raw_equal_bytes=SIZE - len(raw), non_relocation_bytes=SIZE - 4,
                equal_non_relocation_bytes=SIZE - 4, percent=100.0, diffs=diffs)


def controls(t, o):
    """Every mutation must be rejected; returns (rejected, total)."""
    trials = []
    for i in range(SIZE):
        for bit in (1, 0x80):
            b = bytearray(t["body"]); b[i] ^= bit; trials.append((dict(t, body=bytes(b)), o))
        if not RELOC_OFF <= i < RELOC_OFF + 4:
            b = bytearray(o["body"]); b[i] ^= 1; trials.append((t, dict(o, body=bytes(b))))
    trials += [(dict(t, body=t["body"][:-1]), o), (t, dict(o, body=o["body"][:-1])),
               (dict(t, start=START + 1), o), (dict(t, end=END + 1), o), (dict(t, cie=CIE_VA + 8), o),
               (dict(t, lsda=True), o), (t, dict(o, lsda=True)), (t, dict(o, relocs=[])),
               (t, dict(o, relocs=o["relocs"] * 2))]
    for k in ("offset", "kind", "width", "addend"):
        trials.append((t, dict(o, relocs=[dict(o["relocs"][0], **{k: o["relocs"][0][k] + 1})])))
    trials.append((t, dict(o, relocs=[dict(o["relocs"][0], symbol="unexpected")])))
    for i in range(len(t["cfa"])):
        trials.append((dict(t, cfa=t["cfa"][:i] + t["cfa"][i + 1:]), o))
        trials.append((t, dict(o, cfa=o["cfa"][:i] + ["mutated"] + o["cfa"][i + 1:])))
    rejected = 0
    for a, b in trials:
        try:
            audit(a, b)
        except ValueError:
            rejected += 1
    require(rejected == len(trials), f"controls accepted: {len(trials) - rejected}")
    return rejected, len(trials)


def pack(x): return dict(x, body=x["body"].hex(), body_sha256=sha(x["body"]))


def unpack(x):
    y = dict(x, body=bytes.fromhex(x["body"]))
    require(sha(y["body"]) == y.pop("body_sha256"), "saved body digest")
    return y


def verify(mode, write=False, build=True):
    ev = HERE / "evidence.json"
    saved = None if write else json.loads(ev.read_text())
    o = rebuild() if build or write else unpack(saved["compiled"])
    t = load_live() if mode == "live" else unpack(saved["target"])
    result = audit(t, o)
    rejected, total = controls(t, o)
    record = dict(work_item=WORK_ITEM, elf_sha256=ELF_SHA, toolchain=TOOLCHAIN, target=pack(t),
                  compiled=pack(o), callee=hex(CALLEE), comparison=result,
                  controls=dict(rejected=rejected, total=total), external_crates=0,
                  forbid_unsafe_code=True, llvm_args=0)
    if write:
        ev.write_text(json.dumps(record, indent=1) + "\n")
    else:
        require(saved == record, "evidence mismatch")
    print(f"[{mode.upper()}] {WORK_ITEM} {SIZE} B raw={result['raw_equal_bytes']}/{SIZE} "
          f"non_reloc={result['equal_non_relocation_bytes']}/{SIZE - 4} (100.00%) diffs=[] 1 PLT32 "
          f"{len(t['cfa'])} CFA ops NO-LSDA callers={t['callers']} rebuild={build or write} "
          f"controls_rejected={rejected}/{total}")
    return record


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--live", action="store_true"); g.add_argument("--offline", action="store_true")
    ap.add_argument("--write", action="store_true", help="regenerate evidence.json (live only)")
    ap.add_argument("--no-rebuild", action="store_true")
    a = ap.parse_args()
    require(not (a.write and a.offline), "--write needs --live")
    verify("live" if a.live else "offline", a.write, not a.no_rebuild)
