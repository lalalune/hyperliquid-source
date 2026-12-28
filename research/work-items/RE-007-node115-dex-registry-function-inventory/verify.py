"""Decide every dex-registry candidate function of node #115 and derive total_function_windows.

Candidates: RE-001 owners rows owned by dex-registry, the scope-closure callee rows, registered
dex-registry windows and open copies of those windows (same bytes with rip-relative and rel32
call/jump fields zeroed, same registry names and the same bytes at every rip-relative lea target, as many as the str length loaded next).
Rules, in order: registered window keeps its registered component; RE-001 proved own-type row is
registry; a row in this packet's REVIEWED table takes its cited owner; reviewed scope-split row keeps
its class; open copy of a first-party registry window is registry; otherwise a scope-split row with another component's Location or a generic body keeps that class;
otherwise the owner follows the direct callers (fixpoint over open candidates): registry only when
every caller is registry and the body holds a registry or foundation Location or a registry name
(no Location and no name: dependency; another component's Location: that component); any caller in
another first-party component makes it that component's; callers that are unknown, undecided, sysroot,
crate or dependency only leave it undecided.  Run: python3 verify.py [--write].  It prints the counts and compares inventory.json.
"""
import csv, gzip, importlib.util, json, sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "dexreg_scope_split", HERE.parent / "RE-007-node115-dex-registry-scope-split/verify.py")
SP = importlib.util.module_from_spec(_spec)
_argv, sys.argv = sys.argv, ["verify.py"]
_spec.loader.exec_module(SP)
sys.argv = _argv
SC, L, ROOT = SP.SC, SP.L, SP.ROOT
ME = "dex-registry"
REVIEWED = {
    0x38e06a0: ("callers:evm", "read-precompile table 0x646e4e0 entry 0x0802 (state-index ledger)"),
    0x38e2e10: ("callers:evm", "read-precompile table 0x646e4e0 entry 0x080f (state-index ledger)"),
    0x4102fb0: ("callers:exchange", "JSON decoder of struct DeployerState, the outcome-deployer state: its map key enum "
                "lists the five outcome sub-deployer actions (RE-007-node115-dex-registry-deployerstate-owner)"),
    0x44ad030: ("callers:vaults", "Vault::modify: RE-001-node115-vaults-behavior-gates binds 0x44ad030..0x44ad9d4 to "
                "src/vaults/src/modify.rs (indirect slot 0x64e7998); RE-001-i3925-vaults-modify-unwind"),
}
SLOT_OPS_NOTE = ("Registry operations reached only through indirect call slots (no direct caller in the scan), from "
                 "RE-007-i3920-dex-ownership-review (inbound.tsv, anchors.tsv). check_slot_ops() re-decodes every cited "
                 "call site (call qword ptr [rip+slot], or the direct call) and every cited string load (rip-relative lea or "
                 "16-byte movups whose source bytes start with the prefix) in the target. The slot -> destination binding is that packet's reading.")
SLOT_OPS = {
    0x4469de0: (0x64e7c28, ((0x2c45769, None), (0x2c46d22, None), (0x55a7d95, None)),
                ((0x4469e6c, b"too many perp DE"), (0x446a2f6, b"Collateral asset"), (0x446a3d9, b"duplicate perp D")),
                "perp DEX creation: DEX limit, collateral and duplicate-name checks"),
    0x45294a0: (0x64e7c50, ((0x2c463c6, None),),
                ((0x45294d9, b"reserve deployme"), (0x452955c, b"no reserve deplo")),
                "reserve admission check (Main-row refusal, exhausted reserve)"),
    0x448cad0: (0x64e7c68, ((0x2c4a7ef, None), (0x55afbcd, None), (0x55b58cd, None)), (),
                "sub-deployer row apply step (calls the change loop 0x469e2e0 at 0x448cb46)"),
    0x469e2e0: (None, ((0x448cb46, 0x469e2e0),),
                ((0x469e846, b"duplicate sub-de"), (0x469e88d, b"cannot set deplo"), (0x469ea03, b"too many sub-dep")),
                "sub-deployer change loop: deployer, repeat and limit checks"),
}


def _insn(a):
    return next(L.CS.disasm(L.NODE[L.offset(a):L.offset(a) + 16], a))


def check_slot_ops():
    for s, (slot, calls, anchors, _) in SLOT_OPS.items():
        assert s in L.END, "%#x is not an FDE start" % s
        for site, dest in calls:
            i = _insn(site)
            assert i.mnemonic == "call", (hex(site), i.mnemonic)
            if dest is None:
                o = i.operands[0]
                assert o.type == L.MEM and o.mem.base == L.x86.X86_REG_RIP, hex(site)
                assert i.address + i.size + o.mem.disp == slot, (hex(site), hex(slot))
            else:
                assert i.operands[0].imm == dest, (hex(site), hex(dest))
        for site, prefix in anchors:
            i = _insn(site)
            assert s <= site < L.END[s], hex(site)
            m = [o for o in i.operands if o.type == L.MEM and o.mem.base == L.x86.X86_REG_RIP]
            assert len(m) == 1, hex(site)
            t = i.address + i.size + m[0].mem.disp
            assert L.NODE[L.offset(t):L.offset(t) + len(prefix)] == prefix, (hex(site), prefix)


OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"


def owners():
    out = {}
    with gzip.open(OWNERS, "rt") as fh:
        for x in csv.DictReader(fh, delimiter="\t"):
            out[int(x["start_va"], 16)] = x
    return out


def lea_heads(a):
    """Bytes each rip-relative lea points at, as many as the next small immediate (a str length), else one."""
    ins = list(L.CS.disasm(SP.body(a), a))
    heads = []
    for k, i in enumerate(ins):
        if i.mnemonic == "lea" and i.operands[1].type == L.MEM and i.operands[1].mem.base == L.x86.X86_REG_RIP:
            t = i.address + i.size + i.operands[1].mem.disp
            o = L.offset(t)
            n = 1
            for j in ins[k + 1:k + 4]:
                if j.mnemonic == "mov" and len(j.operands) == 2 and j.operands[1].type == L.x86.X86_OP_IMM \
                        and 0 < j.operands[1].imm <= 64:
                    n = j.operands[1].imm
                    break
            heads.append(L.NODE[o:o + n] if o is not None else None)
    return heads


def fingerprint(a):
    return (SP.masked(a), tuple(SC.names(a)), tuple(lea_heads(a)))


def comp(w):
    return w["component"] + ("/dependency" if w.get("dependency") else "")


def derive():
    callers, files = L.scan()
    reg = {w["start"]: w for w in L.byte_progress.load_registry(ROOT)["windows"] if w["target"] == "node115"}
    own = owners()
    scope = json.loads((HERE.parent / "RE-007-node115-dex-registry-scope-closure/scope.json").read_text(encoding="utf-8"))
    split = {r["start"]: r for r in json.loads(
        (HERE.parent / "RE-007-node115-dex-registry-scope-split/split.json").read_text(encoding="utf-8"))["rows"]}
    mine = sorted(s for s, w in reg.items() if w["component"] == ME and not w.get("dependency"))
    cand = {s for s, x in own.items() if x["owner"] == "component:" + ME}
    cand |= {r["start"] for r in scope["closure"]} | {s for s, w in reg.items() if w["component"] == ME}
    by_size = defaultdict(list)
    for a, e in L.END.items():
        by_size[e - a].append(a)
    copy_of, fp = {}, {}
    for s in mine:
        if L.END.get(s) != reg[s]["end"]:
            continue
        twins = [x for x in by_size[reg[s]["end"] - s] if x != s and x not in reg]
        if not twins:
            continue
        fp.setdefault(s, fingerprint(s))
        for x in twins:
            if SP.masked(x) == fp[s][0] and fingerprint(x) == fp[s]:
                copy_of.setdefault(x, s)
    cand |= set(copy_of)
    check_slot_ops()
    cand |= set(SLOT_OPS)
    dec, why = {}, {}
    for s in cand:
        if s in reg:
            dec[s], why[s] = "registered:" + comp(reg[s]), reg[s].get("label", "")[:80]
        elif own.get(s, {}).get("class") == "proved" and own[s]["owner"] == "component:" + ME:
            dec[s], why[s] = "registry", "RE-001 owners proved %s %s" % (own[s]["rule"], own[s]["evidence"][:60])
        elif s in REVIEWED:
            dec[s], why[s] = REVIEWED[s]
        elif s in SLOT_OPS:
            dec[s], why[s] = "registry", "indirect-slot op (RE-007-i3920-dex-ownership-review): " + SLOT_OPS[s][3]
        elif s in split and split[s]["cls"] in ("registry", "undecided") and s in SP.REVIEWED:
            dec[s], why[s] = split[s]["cls"], "scope-split reviewed: " + split[s]["why"][:70]
        elif s in copy_of:
            dec[s], why[s] = "registry", "copy of registered window %#x (masked bytes, registry names and lea str bytes equal)" % copy_of[s]
        elif s in split and split[s]["cls"] == "other":
            dec[s], why[s] = "callers:" + (split[s]["owner"] or "other"), "scope-split body: " + split[s]["why"][:70]
        elif s in split and split[s]["cls"] == "dependency":
            dec[s], why[s] = "dependency", "scope-split body: " + split[s]["why"][:70]
    def caller_owner(c):
        if c in reg:
            return comp(reg[c])
        if c in cand:
            d = dec.get(c)
            if d is None:
                return None
            return d.split(":", 1)[1] if d.startswith("callers:") else (ME if d == "registry" else d)
        x = own.get(c)
        return x["owner"].replace("component:", "") if x and x["owner"] else "unknown"
    open_rows = sorted(s for s in cand if s not in dec)
    for _ in range(64):
        changed = False
        for s in open_rows:
            cs = sorted(c for c in callers.get(s, ()) if c is not None and c != s)
            if not cs:
                new = "undecided"
            else:
                os_ = [caller_owner(c) for c in cs]
                if None in os_:
                    continue
                kinds = sorted(set(os_))
                vague = [k for k in kinds if k in ("undecided", "unknown") or k.endswith("/dependency")
                         or k.startswith(("sysroot:", "crate:"))]
                definite = [k for k in kinds if k != ME and k not in vague]
                if kinds == [ME]:
                    locs = {f for _, f in files.get(s, ())}
                    fp_loc = sorted({SP.component_of(f) or "first-party:?" for f in locs if L.first_party(f)})
                    others = [c for c in fp_loc if c not in (ME, "foundation")]
                    if others:
                        new = "callers:" + others[0]
                    else:
                        new = "registry" if (fp_loc or SC.names(s)) else "dependency"
                elif definite:
                    new = "callers:" + "+".join(sorted({x for k in definite for x in k.split("+")}))
                else:
                    new = "undecided"
            if dec.get(s) != new:
                dec[s], why[s], changed = new, "callers " + " ".join("%#x" % c for c in cs[:6]), True
        if not changed:
            break
    for s in open_rows:
        if s not in dec:
            dec[s], why[s] = "undecided", "callers form an open cycle"
    def generic(c):
        k = caller_owner(c)
        return k is not None and (k.endswith("/dependency") or k.startswith(("sysroot:", "crate:")))
    for s in open_rows:
        if dec[s] != "undecided" or s in SP.REVIEWED or s in REVIEWED:
            continue
        seen, frontier, reached = {s}, [s], set()
        for _ in range(4):
            nxt = []
            for a in frontier:
                for c in callers.get(a, ()):
                    if c is None or c in seen:
                        continue
                    seen.add(c)
                    if generic(c):
                        nxt.append(c)
                    else:
                        reached.add(caller_owner(c) or "undecided")
            frontier = nxt
        if frontier or not reached or reached & {"undecided", "unknown"}:
            continue
        locs = {f for _, f in files.get(s, ())}
        plain = not [f for f in locs if L.first_party(f)] and not SC.names(s)
        others = sorted({x for k in reached - {ME} for x in k.split("+")})
        if others:
            dec[s] = "callers:" + "+".join(others)
        else:
            dec[s] = "dependency" if plain else "registry"
        why[s] = "first-party code above generic callers: " + " ".join(sorted(reached))
    rows = [dict(start=s, end=L.END[s], decision=dec[s], why=why[s],
                 owners=(own[s]["class"] + ":" + own[s]["rule"]) if s in own else "") for s in sorted(cand)]
    cnt = Counter()
    size = Counter()
    for r in rows:
        k = r["decision"] if not r["decision"].startswith("callers:") else "callers (other components)"
        cnt[k] += 1
        size[k] += r["end"] - r["start"]
    owned = cnt["registered:" + ME]
    total = owned + cnt["registry"]
    summary = dict(classes={k: [cnt[k], size[k]] for k in sorted(cnt)},
                   registered_first_party=owned, open_registry=cnt["registry"], undecided=cnt["undecided"],
                   total_function_windows=[total, total + cnt["undecided"]])
    return dict(target_sha256=L.SHA, summary=summary, rows=rows)


def main():
    doc = derive()
    for k, v in doc["summary"]["classes"].items():
        print("%-34s %5d %9d" % (k, v[0], v[1]))
    for k in ("registered_first_party", "open_registry", "undecided", "total_function_windows"):
        print(k, doc["summary"][k])
    for r in doc["rows"]:
        if r["decision"] in ("registry", "undecided"):
            print("%#x %6d %-10s %s" % (r["start"], r["end"] - r["start"], r["decision"], r["why"][:90]))
    path = HERE / "inventory.json"
    if "--write" in sys.argv:
        path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        print("wrote inventory.json")
        return 0
    old = json.loads(path.read_text(encoding="utf-8"))
    if old["target_sha256"] != doc["target_sha256"]:
        print("FAIL target")
        return 1
    live = {r["start"]: r for r in doc["rows"]}
    moved = [r for r in old["rows"] if r["start"] in live and r["decision"] != live[r["start"]]["decision"]]
    print("pinned rows %d, live rows %d, decisions changed since pinning %d" % (len(old["rows"]), len(live), len(moved)))
    for r in moved[:20]:
        print("  %#x %s -> %s" % (r["start"], r["decision"], live[r["start"]]["decision"]))
    print("PASS: inventory.json reproduces" if not moved and len(old["rows"]) == len(live) else "DRIFT: registrations moved since pinning (see above)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
