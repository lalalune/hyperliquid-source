"""RE-006 node #115: call edges joining the book unlink wrappers and ring append in the insert/match twins.

Static only. Reads the node #115 ELF, takes the FDE extent of each of the four insert/match twins named in
RE-006-node115-book-ring-append, decodes every rel32 near call (opcode E8) inside that extent, and records
the calls whose target is an unlink wrapper (a direct caller of the unlink bodies 0x58dfbc0 / 0x58dff20 of
src/node115-book-order-unlink) or one of the two ring append twins.
"""
import argparse, hashlib, json, struct, sys
from pathlib import Path
import importlib.util as iu

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS = HERE / "records.json"


def load(name, rel):
    spec = iu.spec_from_file_location(name, ROOT / rel)
    mod = iu.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


base = load("verify", "research/work-items/RE-006-node115-btree-search-byte-matches/verify.py")
mut = load("re006_mut", "research/work-items/RE-006-node115-btree-mutation-byte-matches/verify.py")

UNLINK = [0x58dfbc0, 0x58dff20]
APPEND = [0x5911890, 0x5911b30]
ROOTS = [0x5901dd0, 0x5905cf0, 0x5909b30, 0x590da50]


def calls(read, start, size, corrupt=None):
    code = bytearray(read(start, size))
    if corrupt is not None and start <= corrupt < start + size:
        code[corrupt - start] ^= 0x40
    out = []
    for i in range(size - 4):
        if code[i] == 0xE8:
            rel, = struct.unpack_from("<i", code, i + 1)
            out.append((start + i, start + i + 5 + rel))
    return out


def build(binary, corrupt=None):
    if hashlib.sha256(binary).hexdigest() != base.SHA256:
        raise RuntimeError("target binary SHA-256 mismatch")
    secs = base.sections(binary)
    read = base.va_reader(binary, secs)
    ext = {s: z for z, lst in mut.fde_table(binary, secs).items() for s in lst}
    starts = sorted(ext)
    wrappers = {}
    for w in [0x58e1400, 0x58e1f40, 0x58e2a80, 0x58e36c0]:
        tg = sorted(set(t for _s, t in calls(read, w, ext[w]) if t in UNLINK))
        if not tg:
            raise RuntimeError(hex(w) + ": no unlink call")
        wrappers[w] = tg
    rows = []
    for r in ROOTS:
        edges = [(s, t) for s, t in calls(read, r, ext[r], corrupt) if t in wrappers or t in APPEND]
        un = [e for e in edges if e[1] in wrappers]
        ap = [e for e in edges if e[1] in APPEND]
        rows.append({
            "caller": f"0x{r:x}", "caller_end": f"0x{r + ext[r]:x}", "caller_size": ext[r],
            "unlink_wrapper_calls": [{"site": f"0x{s:x}", "wrapper": f"0x{t:x}", "wrapper_size": ext[t],
                                      "unlink_targets": [f"0x{u:x}" for u in wrappers[t]]} for s, t in un],
            "append_calls": [{"site": f"0x{s:x}", "append": f"0x{t:x}"} for s, t in ap],
            "unlink_before_append": bool(un and ap and max(s for s, _ in un) < min(s for s, _ in ap)),
        })
    return {"work_item": "RE-006-node115-unlink-append-join", "target_binary": "artifacts/node/115/hl-node",
            "target_sha256": base.SHA256, "rows": rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    binary = base.BINARY.read_bytes()
    rec = build(binary)
    text = json.dumps(rec, indent=2, sort_keys=True) + "\n"
    if a.write:
        RECORDS.write_text(text, encoding="utf-8")
    elif RECORDS.read_text(encoding="utf-8") != text:
        print("records.json is stale", file=sys.stderr)
        return 1
    if a.self_test:
        site = int(rec["rows"][0]["unlink_wrapper_calls"][0]["site"], 16)
        bad = build(binary, corrupt=site + 4)
        if bad["rows"][0]["unlink_wrapper_calls"]:
            print("corruption control did not fail", file=sys.stderr)
            return 1
    print("ok:", len(rec["rows"]), "callers,", sum(len(r["unlink_wrapper_calls"]) for r in rec["rows"]), "unlink-wrapper calls,",
          sum(len(r["append_calls"]) for r in rec["rows"]), "append calls")
    return 0


if __name__ == "__main__":
    sys.exit(main())
