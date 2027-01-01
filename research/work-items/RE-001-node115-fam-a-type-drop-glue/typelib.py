"""Type expressions of the recovered state type library, with every name resolved to a full path."""
import re

MODS = ["lib", "staking", "small", "bridge", "agents", "votes", "records", "exch", "book", "trackers", "oracle_hip3", "spot_evm"]
STD = {"String": "String", "Vec": "Vec", "Option": "Option", "Box": "Box", "BTreeMap": "std::collections::BTreeMap",
       "BTreeSet": "std::collections::BTreeSet", "VecDeque": "std::collections::VecDeque", "PhantomData": "std::marker::PhantomData",
       "IndexMap": "indexmap::IndexMap"}
PRIM = set("u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize f32 f64 bool char str".split())
KEYW = {"dyn", "mut", "const", "as", "static", "pub", "crate", "self", "super", "fn"}
MARKETS = ["book::PerpMarket", "book::SpotMarket"]
ROOT = "alt_state_decode::"


def clean(s):
    kept = []; i = 0
    while i < len(s):
        if s.startswith("//", i):
            j = s.find("\n", i); i = len(s) if j < 0 else j
        elif s[i] == '"':
            j = i + 1
            while j < len(s):
                if s[j] == "\\": j += 2; continue
                if s[j] == '"': break
                j += 1
            kept.append(s[i:j + 1]); i = j + 1
        else:
            kept.append(s[i]); i += 1
    s = "".join(kept); out = []; i = 0
    while i < len(s):
        if s.startswith("\x23[", i) or s.startswith("\x23![", i):
            d = 0; i = s.index("[", i)
            while True:
                if s[i] == "\x22": i = s.index("\x22", i + 1)
                d += (s[i] == "[") - (s[i] == "]"); i += 1
                if not d: break
        else: out.append(s[i]); i += 1
    return "".join(out)


def split(s):
    out = []; d = 0; cur = ""
    for c in s:
        if c in "<([{": d += 1
        if c in ">)]}": d -= 1
        if c == "," and not d: out.append(cur); cur = ""
        else: cur += c
    return [x.strip() for x in out + [cur] if x.strip()]


def body(s, i):
    o = s[i]; c = {"{": "}", "(": ")"}[o]; d = 0
    for j in range(i, len(s)):
        d += (s[j] == o) - (s[j] == c)
        if not d: return s[i + 1:j]


class Lib:
    def __init__(self, path):
        src = {m: clean((path / (m + ".rs")).read_text()) for m in MODS if m != "staking"}
        i = src["lib"].index("pub mod staking {"); st = body(src["lib"], src["lib"].index("{", i))
        src["staking"] = st; src["lib"] = src["lib"].replace(st, "")
        self.src = src; self.defs = {}; self.alias = {}; self.uses = {}; self.macro = {}
        for m, s in src.items():
            self.defs[m] = {}; self.alias[m] = {}; self.uses[m] = {}
            self.macro[m] = {x.strip() for a in re.findall(r"\bids!\(\s*\w+:([^)]*)\)", s) for x in a.split(",")}
            for x in re.finditer(r"\btype\s+(\w+)\s*(<[^=]*>)?\s*=\s*([^;]+);", s):
                if "pub" in s[max(0, x.start() - 5):x.start()]: self.alias[m][x.group(1)] = (self.params(x.group(2)), x.group(3))
            for x in re.finditer(r"\b(struct|enum)\s+(\w+)\s*(<[^{(;=]*(?:=[^{(;>]*)?>)?\s*(?:where[^{]*)?([{(;])", s):
                kind, name, gen, o = x.groups(); fs = []
                for v in split(body(s, x.end() - 1)) if o != ";" else []:
                    if kind == "enum":
                        k = re.search(r"[({]", v)
                        if k and "=" not in v[:k.start()]:
                            fs += [f.split(":", 1)[1] if v[k.start()] == "{" else f for f in split(body(v, k.start()))]
                    else: fs.append(v.split(":", 1)[1] if o == "{" else v)
                fs = [re.sub(r"^pub(\([^)]*\))?\s+", "", f.strip()) for f in fs]
                self.defs[m].setdefault(name, (self.params(gen), fs, "pub" in s[max(0, x.start() - 5):x.start()]))
            for u in re.findall(r"\buse (?:super::|crate::)?(%s)::([^;]*);" % "|".join(MODS[2:]), s):
                for n in u[1].strip("{}").split(","): self.uses[m][n.strip()] = u[0]

    def params(self, g): return [re.split(r"[:=]", x)[0].strip() for x in split((g or "<>").strip()[1:-1])]

    def has(self, m, n): return n in self.defs[m] or n in self.alias[m] or n in self.macro[m]

    def name(self, m, n, env):
        if n in env: return env[n]
        if n in PRIM or n in KEYW: return n
        if self.has(m, n): w = m
        elif n in self.uses[m]: w = self.uses[m][n]
        elif not self.has("lib", n) and n in STD: return STD[n]
        else: w = "lib"
        return ROOT + ("" if w == "lib" else w + "::") + n

    def qual(self, m, t, env):
        t = " ".join(t.split()); out = []; i = 0
        for x in re.finditer(r"(?<![\w])[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*", t):
            out.append(t[i:x.start()]); p = x.group().split("::"); i = x.end()
            if p[0] in ("super", "crate"): p = p[1:]
            if p[0] in ("std", "core", "alt_u256", "bytes", "rustc_hash", "indexmap"): out.append("::".join(p))
            elif len(p) == 1: out.append(self.name(m, p[0], env))
            elif p[0] in env: out.append("<" + env[p[0]] + " as alt_state_decode::book::Market>::" + p[1])
            else: out.append(ROOT + "::".join(p))
        return "".join(out + [t[i:]])

    def walk(self, t, out):
        if t in out: return
        out[t] = 1; args = []
        m = re.match(r"^([\w:]+)(?:<(.*)>)?$", t, re.S)
        if m: args = split(m.group(2) or "")
        elif t[0] == "(": args = split(t[1:-1])
        elif t[0] == "[": args = [re.match(r"^\[(.*?)(;[^;]*)?\]$", t, re.S).group(1)]
        for a in args:
            if not a[0].isdigit(): self.walk(a, out)
        if not m or not m.group(1).startswith(ROOT): return
        p = m.group(1).split("::")[1:]; md = p[0] if len(p) == 2 else "lib"; n = p[-1]
        if md not in self.defs: return
        if n in self.alias[md]:
            ps, b = self.alias[md][n]; self.walk(self.qual(md, b, dict(zip(ps, args))), out)
        elif n in self.defs[md]:
            ps, fs, _ = self.defs[md][n]
            args += ["std::hash::RandomState" if x == "S" else ROOT + "spot_evm::LogData" for x in ps[len(args):]]
            for f in fs: self.walk(self.qual(md, f, dict(zip(ps, args))), out)

    def all(self, extra=()):
        out = {}
        for m in MODS:
            for n, (ps, fs, pub) in self.defs[m].items():
                q = ROOT + ("" if m == "lib" else m + "::") + n
                if pub and not ps: self.walk(q, out)
                elif pub and ps == ["M"]:
                    for k in MARKETS: self.walk(q + "<" + ROOT + k + ">", out)
        for m, s in self.src.items():
            for x in re.finditer(r"\b(?:use_it|both)::<", s):
                d = 0
                for j in range(x.end() - 1, len(s)):
                    d += (s[j] == "<") - (s[j] == ">")
                    if not d: break
                t = s[x.end():j]
                if t not in ("T", "Option<T>"): self.walk(self.qual(m, t, {}), out)
        for t in extra: self.walk(t, out)
        return out
