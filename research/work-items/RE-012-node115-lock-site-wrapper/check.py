"""Compare the #115 lock-site wrapper at 0x4774c50 with the rebuilt LockId::track instance.

Run from the checkout root with the constructor packet's Cargo target directory
as the argument (see README). The ELF authentication, object loading, GOT
resolution and relocation masking come from the constructor packet checker.
Only four-byte relocation fields of the rebuilt object section are masked.
"""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "ctor_check", HERE.parent / "RE-012-node115-ip-semaphore-constructor" / "check.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
require, sha, stable, compare = base.require, base.sha, base.stable, base.compare

START = 0x4774c50
FRAGMENTS = ["12node115_base7lock_id6LockId5track"]
ANCHORS = {
    "LocalKey$LT$T$GT$4with": None,
    "8Timespec3now": 0x5c842e0,
    "11occurrences10occurrence": 0x1563d10,
    "LimitedDisplay": None,
    "3fmt3num3impyNtB9_7Display3fmt": 0x1689420,
    "5stdio7__eprint": 0x5c9b900,
    "_rjem_sdallocx": 0x635de30,
    "7Profile13timed_acquire": 0x47849c0,
    "lock_id..Pop": 0x4787f20,
    "_Unwind_Resume": 0x63f0a50,
    "panicking16panic_in_cleanup": 0x1680cab,
}
EXACT = {96: 0x476a390, 146: 0x476a290, 78: 0x64965f8, 135: 0x64965f8, 219: 0x7e15c1, 355: 0x432670,
         274: 0x4769f70, 296: 0x476a0f0, 318: 0x476a170}
CALLER = (0x4770f40, ["4Pool17try_acquire_owned"])


def bindings(im, slots, start, body, obj, sec):
    """As in the constructor packet; a relaxed GOTTPOFF field holds the
    thread-pointer offset itself, recorded as tpoff."""
    out = []
    for at, kind, addend, symbol in obj.rela(sec):
        disp, = base.struct.unpack_from("<i", body, at)
        if kind == 22:
            out.append(dict(offset=at, kind=kind, addend=addend, symbol=stable(symbol[0]), tpoff=disp))
            continue
        ref = start + at + disp - addend
        resolved = slots.get(ref) if kind in base.GOT_KINDS else ref
        require(resolved is not None, "unresolved GOT slot %x" % ref)
        out.append(dict(offset=at, kind=kind, addend=addend, symbol=stable(symbol[0]), target=resolved))
    return out


def swapped(code, body, comparison):
    """The residual: the profile LEA and the site-pointer load are exchanged
    at both call sites. Exchanging those two 4-byte instructions back must
    leave a relocation-qualified body; this is a stated residual, not credit."""
    lea = bytes.fromhex("488d7270")
    load = bytes.fromhex("498b4610")
    fixed, sites = bytearray(code), []
    at = 0
    while True:
        at = code.find(load + lea, at)
        if at < 0:
            break
        fixed[at:at + 8] = lea + load
        sites.append(at)
        at += 8
    require(len(sites) == 2, "expected two exchanged pairs, saw %d" % len(sites))
    return sites, bytes(fixed)


def check(directory):
    im = base.load_image()
    slots = base.dynamic(im)
    objects = base.load(directory)
    obj, name, sec, code = base.choose(objects, FRAGMENTS)
    _, end = im.exact_fde(START)
    at = im.offset(START)
    body = im.blob[at:at + end - START]
    masks = [dict(offset=o, kind=k, addend=a, **({"relaxation": "gottpoff-ie-le"} if k == 22 else {}))
             for o, k, a, _ in obj.rela(sec)]
    binds = bindings(im, slots, START, body, obj, sec)
    row = dict(start=START, end=end, purpose="lock-site wrapper (LockId::track instance)", credit=True,
               symbol=stable(name), source_offset=0, source_size=len(code), target_size=end - START,
               source_body_sha256=sha(code), target_body_sha256=sha(body), target=body.hex(),
               relocations=masks, bindings=binds, comparison=None)
    require(len(code) == len(body), "extent %d != %d" % (len(code), len(body)))
    row["comparison"] = compare(code, body, masks)
    sites, fixed = swapped(code, body, row["comparison"])
    after = compare(fixed, body, masks)
    require(after["relocation_qualified"], "exchange does not explain the residual")
    row["residual"] = dict(exchanged_instruction_pairs=sites, instructions=["lea rsi,[rdx+0x70]", "mov rax,[r14+0x10]"],
                          differing_bytes=len(row["comparison"]["non_relocation_difference_offsets"]),
                          relocation_qualified_after_exchange=True)
    calls = {}
    for b in binds:
        if b["kind"] == 22:
            require(b["tpoff"] == -0x488 and "WORKER_THREAD_STATE" in b["symbol"], "worker TLS site")
            continue
        for frag, addr in ANCHORS.items():
            if frag in b["symbol"] and addr is not None:
                require(b["target"] == addr, "anchor %s -> %r" % (frag, b["target"]))
                calls[frag] = addr
    require(set(calls) == {k for k, v in ANCHORS.items() if v is not None}, "unbound anchors")
    at_offset = {b["offset"]: b.get("target") for b in binds}
    require(all(at_offset.get(o) == t for o, t in EXACT.items()), "exact call/table sites")
    cobj, cname, csec, ccode = base.choose(objects, CALLER[1])
    cstart = CALLER[0]
    _, cend = im.exact_fde(cstart)
    cat = im.offset(cstart)
    cbody = im.blob[cat:cat + cend - cstart]
    cb = base.bindings(im, slots, cstart, cbody, cobj, csec)
    hit = [b for b in cb if b["symbol"] == stable(name)]
    require(hit and all(b["target"] == START for b in hit), "caller does not bind the track instance")
    return dict(target_sha256=base.SHA256, records=[row], caller=dict(start=cstart, symbol=stable(cname),
                track_call_offsets=[b["offset"] for b in hit])), code.hex() + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, data = check(args.directory)
    r = report["records"][0]
    c = r["comparison"]
    state = "raw equal" if c.get("raw_equal") else "relocation-qualified" if c.get("relocation_qualified") else "unmatched"
    print("%#x %s: %d/%d %s; residual pairs at %s" % (r["start"], r["purpose"], r["source_size"], r["target_size"],
                                                  state, r["residual"]["exchanged_instruction_pairs"]))
    print("caller %#x binds the instance at %s" % (report["caller"]["start"], report["caller"]["track_call_offsets"]))
    if args.write:
        (HERE / "records.json").write_text(json.dumps(report, indent=1) + "\n")
        (HERE / "rebuilt.hex").write_text(data)


if __name__ == "__main__":
    main()
