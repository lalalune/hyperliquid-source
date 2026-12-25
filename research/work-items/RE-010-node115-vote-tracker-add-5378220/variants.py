#!/usr/bin/env python3
"""Negative source variants of Signers::all for 0x5378220 (run 50). Each variant edits a copy of harness/,
builds it with verify.py's build() and prints the same masked comparison numbers. The captured binary is
only read. Usage: python3 variants.py [NAME ...] (default: all)."""
import difflib
import re
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify  # noqa: E402

OLD = "It(self.first.take().map(Signer::First).into_iter().chain(self.second.take().map(Signer::Second)))"
BYVAL = [("fn all(&mut self) -> impl Iterator<Item = Signer<Self::A, Self::B>>;",
          "fn all(self) -> impl Iterator<Item = Signer<Self::A, Self::B>>;"),
         ("fn all(&mut self) -> impl Iterator<Item = Signer<A, B>> {", "fn all(self) -> impl Iterator<Item = Signer<A, B>> {")]
VARIANTS = {
    "let-a-let-b": ("{ let a = self.first.take().map(Signer::First); let b = self.second.take().map(Signer::Second); "
                    "It(a.into_iter().chain(b)) }", []),
    "b-taken-first": ("{ let b = self.second.take().map(Signer::Second); let a = self.first.take().map(Signer::First); "
                      "It(a.into_iter().chain(b)) }", []),
    "tuple-take": ("{ let (a, b) = (self.first.take(), self.second.take()); "
                   "It(a.map(Signer::First).into_iter().chain(b.map(Signer::Second))) }", []),
    "closures": ("It(self.first.take().map(|a| Signer::First(a)).into_iter().chain(self.second.take().map(|b| Signer::Second(b))))", []),
    "into-iter-then-map": ("It(self.first.take().into_iter().map(Signer::First).chain(self.second.take().into_iter().map(Signer::Second)))", []),
    "iter-chain-fn": ("It(core::iter::chain(self.first.take().map(Signer::First), self.second.take().map(Signer::Second)))", []),
    "intoiterator-into-iter": ("It(IntoIterator::into_iter(self.first.take().map(Signer::First))"
                               ".chain(IntoIterator::into_iter(self.second.take().map(Signer::Second))))", []),
    "two-slot-array": ("{ let mut v: [Option<Signer<A, B>>; 2] = [None, None]; v[0] = self.first.take().map(Signer::First); "
                       "v[1] = self.second.take().map(Signer::Second); let [a, b] = v; It(a.into_iter().chain(b)) }", []),
    "by-value-self": ("It(self.first.map(Signer::First).into_iter().chain(self.second.map(Signer::Second)))", BYVAL),
    "by-value-destructure": ("{ let Signers { first, second } = self; "
                             "It(first.map(Signer::First).into_iter().chain(second.map(Signer::Second))) }", BYVAL),
}


def regs(x):
    return re.sub(r"0x[0-9a-f]+", "X", re.sub(r"\b(r[a-z0-9]+|e[a-z]{2}|[a-d][lh]|[sd]il|[sb]pl|xmm\d+)\b", "R", x))


def main():
    names = sys.argv[1:] or list(VARIANTS)
    target = verify.masked(verify.target_body())
    home = verify.PACKET
    for name in names:
        new, extra = VARIANTS[name]
        with tempfile.TemporaryDirectory(prefix="vote-variant-") as tmp:
            pkt = Path(tmp) / "pkt"
            shutil.copytree(home / "harness", pkt / "harness")
            main_rs = pkt / "harness" / "src" / "main.rs"
            s = main_rs.read_text()
            assert OLD in s
            s = s.replace(OLD, new)
            for o, n in extra:
                assert o in s, o
                s = s.replace(o, n)
            main_rs.write_text(s)
            verify.PACKET = pkt
            try:
                _, code = verify.build(Path(tmp) / "t")
            finally:
                verify.PACKET = home
        b = verify.masked(code)
        m = difflib.SequenceMatcher(None, target, b, autojunk=False).ratio()
        r = difflib.SequenceMatcher(None, [regs(x) for x in target], [regs(x) for x in b], autojunk=False).ratio()
        print("%-24s source_bytes %d masked_ratio %.4f register_masked_ratio %.4f" % (name, len(code), m, r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
