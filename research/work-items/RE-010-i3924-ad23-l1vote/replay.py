"""Static #115 handlers and outer drop, with synthetic call contracts."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import FunctionType

import x86_115 as node
from byte_progress import digest, require

PRIOR = Path(__file__).resolve().parents[1] / "RE-010-node115-validator-l1-vote-handler"
RELEASE = 0x64df4a0
RESUME = 0x63f0a50
EXCEPTION = 0x7700000200


def prior():
    for name, sha in (
        ("verify.py", "fdff4e6a86a1d39009d3ea22e88822e843730b521512026fde0ae381bf4a975e"),
        ("cases.tsv", "e8a9f198191a487a5549f41216ff933b45f2cb0706d5a95fe1e9d5f096573650"),
    ):
        require(digest((PRIOR/name).read_bytes()) == sha, "prior interpreter fixture " + name)
    spec = spec_from_file_location("vote_handler", PRIOR/"verify.py")
    p = module_from_spec(spec)
    spec.loader.exec_module(p)
    return p


def scenarios(p):
    seen = set()
    for case in p.SCENARIOS:
        seen.add(case[1:])
        yield case
    # Complete the matrix, including each interior niche of Outcome.
    kinds = [kind for kind in p.KINDS if kind[1] != p.NICHE + 5]
    kinds += [("C_empty", p.NICHE + 2, "", 1), ("P_empty", p.NICHE + 3, "", 1)]
    kinds += [(f"O_inner{i}", (1 << 63) + i, "", 1) for i in range(1, 12)]
    for label, word, text, flag in kinds:
        for alias in (None, p.VALIDATOR):
            for tracker, apply in [("err", "ok"), (0, "ok"), (1, "err"), (1, "ok")]:
                key = (word, text, flag, alias, tracker, apply)
                if key not in seen:
                    name = label + "_" + ("validator" if alias else "user") + f"_{tracker}_{apply}"
                    yield (name,) + key
                    seen.add(key)


class Stop(Exception):
    """A synthetic nonreturning hook was reached."""


def replay(image, c, sites, p):
    copy, = [r for r in p.COPIES if r[0] == c.name]
    require(copy[1:] == (c.start, c.clone, c.apply, c.drop, c.table, c.table + 28, c.shift),
            "prior copy identity")
    seen = set()
    drops = set()
    calls = set()
    covered = set()

    # Each exception transfers to the landing pad selected by the actual
    # call-site row. This injects a fault at a contract boundary, without
    # assuming that the boundary's provider actually unwinds.
    class Observed(node.Machine):
        def landing(self, row, action):
            offset = row.next - 1 - c.start
            (begin, size, pad, act), = [s for s in sites if s[0] <= offset < s[0] + s[1]]
            require(act == action and pad == (1637 if action else 1618), "unexpected cleanup")
            covered.add((begin, size, pad, act))
            events.append([row.va - c.start, pad, act])
            self.stub(lambda m: None)
            self.regs[node.RAX] = EXCEPTION
            return c.start + pad

        def release(self, mm):
            require((mm.regs[p.RDI], mm.regs[p.RSI], mm.regs[p.RDX]) ==
                    (p.TEXT_SRC, len(scenario[2]), 0), "input allocation release")
            released.append("text")

        def run(self, entry, args, stack=()):
            # Execute the outer drop in the interpreter. Keep the hook at
            # entry to preserve the original observation of input ownership.
            self.real = frozenset({c.drop})
            self.memory.statics[RELEASE] = image.relative()[RELEASE]
            self.slots[image.relative()[RELEASE]] = self.release
            return super().run(entry, args, stack)

        def step(self, row):
            if c.start <= row.va < c.end:
                seen.add(row.va)
            elif c.drop <= row.va < c.drop + 82:
                drops.add(row.va)
            else:
                raise ValueError(f"escaped interpreted regions at {row.va:#x}")
            if row.op == "jmp" and row.target == c.nested:
                require(self.regs[p.RDI] == p.VOTE, "outcome drop receiver")
                released.append("outcome")
                self.stub(lambda m: None)
                return self.pop()
            if row.op == "ud2":
                require(mode == "oom1_return", "unexpected trap")
                raise Stop("ud2")
            if row.op not in ("call", "calli"):
                return super().step(row)
            calls.add(row.va)
            dest = row.target if row.op == "call" else self.get(row.a, 8)
            if dest == c.drop:
                require(self.regs[p.RDI] == p.VOTE, "owned drop receiver")
                self.calls[c.drop](self)
                owned.append("input")
                if mode == "double":
                    return self.landing(row, 1)
            if dest == RESUME:
                require(self.regs[p.RDI] == EXCEPTION, "resume token")
                raise Stop("resume")
            if dest == p.RELATIVE[p.PANIC_SLOT]:
                raise Stop("panic")
            if dest == p.RELATIVE[p.ALLOC_SLOT]:
                allocations.append(self.regs[p.RDI])
                if mode.removesuffix("_return") == f"oom{len(allocations)}":
                    self.stub(lambda mm: None)
                    self.regs[p.RAX] = 0
                    return row.next
            if dest == p.RELATIVE[p.ALLOC_ERROR_SLOT]:
                require(mode.startswith("oom") and (self.regs[p.RDI], self.regs[p.RSI]) ==
                        (1, len(scenario[2])), "allocation error arguments")
                if mode == "oom1_return":
                    self.stub(lambda mm: None)
                    return row.next
                return self.landing(row, 0)
            if dest == c.clone:
                clones.append("nested")
                if mode == f"clone{len(clones)}":
                    return self.landing(row, 0)
            failures = {"lookup": p.RELATIVE[p.LOOKUP_SLOT],
                        "track": p.RELATIVE[p.TRACKER_SLOT],
                        "double": p.RELATIVE[p.TRACKER_SLOT], "apply": c.apply}
            if dest == failures.get(mode):
                return self.landing(row, 0)
            return super().step(row)

    # The same pinned fixture runs with a private Machine factory. Neither
    # the upstream module nor its global Machine binding is modified.
    run = FunctionType(p.run.__code__, dict(vars(p), Machine=Observed),
                       p.run.__name__, p.run.__defaults__)
    rows = []
    faults = {}
    vectors = list(scenarios(p))
    require(len(vectors) == len(set(s[0] for s in vectors)) == 236, "vector count")
    nested = next(s for s in vectors if s[0] == "O_word_3_signer")
    text = next(s for s in vectors if s[0] == "D_len5_signer")
    failures = [(mode, nested) for mode in ("lookup", "clone1", "clone2")]
    failures += [(mode, text) for mode in ("track", "apply", "oom1", "oom2", "double", "oom1_return")]
    for mode, scenario in [("", s) for s in vectors] + failures:
        events, released, owned, allocations, clones = [], [], [], [], []
        try:
            row = run(image, copy, scenario)
        except Stop as exc:
            require(mode and str(exc) == {"double": "panic", "oom1_return": "ud2"}.get(mode, "resume"),
                    "unexpected nonreturning hook")
            faults[mode] = dict(events=events, exit=str(exc), releases=released)
        else:
            require(not mode and not events and row[11] == "input", "unexpected return or drop")
            require(row[7].startswith(row[1] + ":") and
                    (row[9] == "-" or row[9].startswith(row[1] + ":")), "clone variant")
            extras = [hex(scenario[1]), scenario[2], "yes" if scenario[4] else "no",
                      str(scenario[5]), scenario[6]]
            rows.append(row + extras)
        variant = p.variant_of(scenario[1])
        expected = ["outcome"] if variant == 5 else ["text"] if scenario[2] else []
        if mode == "oom1_return":
            require(not owned and not released, "nonreturning allocator contract")
            continue
        require(owned == ["input"] and released == ([] if mode == "double" else expected),
                "single release " + scenario[0])
    require(covered == {s for s in sites if s[2]}, "every protected call-site range")
    legacy = [p.HEADER] + ["\t".join(r[:13]) for r in rows[:len(p.SCENARIOS)]]
    require("\n".join(legacy) + "\n" == p.TABLE.read_text(encoding="utf-8"), "exact legacy observations")
    header = p.HEADER + "\tword\ttext\talias_input\ttracker_input\tapply_input"
    tsv = "\n".join([header] + ["\t".join(r) for r in rows]) + "\n"
    controls = {}
    for name, va, old, new in p.CONTROLS:
        at = va + c.start - p.COPIES[0][1]
        require(image.blob[image.offset(at)] == old, "mutation byte")
        for scenario, row in zip(vectors, rows, strict=True):
            try:
                changed = p.run(image, copy, scenario, {at: new})
            except node.Halt as exc:
                changed = ["halt", str(exc)]
            if changed != row[:13]:
                controls[name] = dict(at=at, old=old, new=new, case=row[0], changed=changed)
                break
        else:
            raise ValueError("missed semantic mutation " + name)
    report = dict(rows=len(rows), faults=faults, instructions=len(seen), drop_instructions=len(drops),
                  call_instructions=len(calls), mutations=controls)
    return tsv, report, seen, drops
