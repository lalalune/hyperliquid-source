"""Static proposal path with two levels of internal nodes."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'proposal-years'))
import years

pair, run = years.pair, years.run
r = pair.r
base = r.STR_AT + 0x10000


class Tree(years.Years):
    def run(self, start):
        data = self.add_region(base, 15*512)
        nodes = keys = 0

        def fill(depth, parent, edge):
            nonlocal nodes, keys
            off = nodes*512
            nodes += 1
            count = 1 if depth == 2 else 5
            r.put(data, off+176, 8, parent)
            r.put(data, off+404, 2, edge)
            r.put(data, off+406, 2, count)
            for j in range(count+1):
                if depth:
                    child = fill(depth-1, base+off, j)
                    r.put(data, off+408+8*j, 8, child)
                if j < count:
                    k = off+184+20*j
                    data[k:k+20] = bytes([keys])*20
                    r.put(data, off+16*j, 8, keys+127)
                    data[off+16*j+8] = keys % 3
                    keys += 1
            return base+off

        root = fill(2, 0, 0)
        assert nodes == 15 and keys == 71
        for i, word in enumerate([2**63, root, 2, keys]):
            self.store(r.sa_ST_AT+48+8*i, 8, word)
        original = bytes(data)
        super().run(start)
        assert original == data


run.__globals__["End"] = Tree
print("capstone", years.prior["cs"].__version__)
pair.evidence([0x241d410, 0x2d57390, 0x2235830, 0x23856c0, pair.PAIR, pair.RECORD, r.sa_WS, r.sa_U64])
for mode in (0,1):
    case = mode, (2024 << 13)+60*16+1, 86399, 1
    wire, status, trace = run(*case)
    print("wire", mode, wire.hex())
    offset = 3+mode
    assert [t for t,_ in trace[offset:offset+142]] == [r.sa_WS,r.sa_U64]*71
    for index in [0,4,5,6,34,35,36,64,65,66,70]:
        for field in [0,1]:
            i = offset+2*index+field
            prefix, error, calls = run(*case, fault=i+1)
            assert prefix == wire[:trace[i][1]-3] and calls == trace[:i+1]
            print("fault", mode, index, field, len(prefix), error.hex())
for site, value in [(0x238589b, 0xb9), (0x23858a2, 3), (0x228dccf, 0x93)]:
    assert run(*case, mutation={site:value}) != run(*case)
    print("detected",hex(site))
