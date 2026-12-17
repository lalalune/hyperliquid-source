"""Extend the static parent probe at the signed decimal call only."""
import contextlib
import io
from pathlib import Path
import runpy
import sys

sys.dont_write_bytecode = True
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(Path(__file__).resolve().parents[1]/"proposal-end/probe.py"))
run = prior["run"]
image = prior["image"]
pair = prior["pair"]
fmt = prior["fmt"]
signed = image.word(0x64e02e0)
spec = image.read(0x459860, 8)
assert signed == 0x1688c00 and spec == bytes.fromhex("c320002069050000")


class Years(prior["End"]):
    def transfer(self, target, call, va):
        if target == fmt and self.regs[2] == 0x459860:
            assert call and self.load(self.regs[1]+8, 8) == signed
            raw = self.load(self.load(self.regs[1], 8), 4)
            year = raw - (1 << 32) if raw >> 31 else raw
            digits = f"{year:+0{spec[5]}d}".encode()
            ptr = self.regs[7]
            assert self.load(ptr+16, 8) == 0
            self.store(ptr, 8, 64)
            self.store(ptr+8, 8, pair.r.STR_AT)
            self.store(ptr+16, 8, len(digits))
            for i, b in enumerate(digits):
                self.store(pair.r.STR_AT+i, 1, b)
            self.regs[0] = 0
            return None
        return super().transfer(target, call, va)


run.__globals__["End"] = Years
if __name__ == "__main__":
    print("capstone", prior["cs"].__version__)
    print("0x64e02e0", hex(signed), "0x459860", spec.hex())
    pair.evidence([0x241d410, 0x227e5c0, prior["date"], fmt, signed, pair.r.sa_WS])
    for mode in (0, 1):
        for year in (-262143,-100000,-99999,-10000,-9999,-10,-1,0,9999,10000,99999,100000,262142):
            packed = ((year << 13) | 16 | 8) & 0xffffffff
            for ns in (0, 1, 123456000):
                case = mode, packed, 86399, ns
                wire, _, trace = run(*case)
                print("wire", *case, wire.hex())
                prefix, error, calls = run(*case, fault=3)
                assert calls == trace[:3] and prefix == wire[:trace[2][1]-3]
                print("fault", *case, prefix.hex(), error.hex())
    for site, value in [(0x1628bd6, 14), (0x1628d0a, 33), (0x227e632, 33)]:
        assert run(*case, mutation={site:value}) != run(*case)
        print("detected", hex(site))
