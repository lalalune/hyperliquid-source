"""RE-005 #3911. Static checks on #115 Peers sort indices. Run at repository root."""
from hashlib import sha256
from itertools import product
from pathlib import Path
import subprocess

if not __debug__:
    raise SystemExit("run with assertions enabled")
elf = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha256(elf.read_bytes()).hexdigest() == digest
print("RE-005 #3911 Linux x86-64 #115", digest)
# Additional sites beyond ../spec/facts.tsv. Decode from the FDE start even
# for isolated instructions. The committed log retains exact bytes and operands.
sites = {
    "4f99e70": """4f99ecd 4f99ed3 4f99ed6 4f99edf 4f99fb4 4f99fbb 4f99fc4 4f99fb9 4f99fe3 4f9a018 4f9a01c
        4f9a0d9 4f9a0f3 4f9a14c 4f9a150 4f9a160 4f9a23e 4f9a252 4f9a256
        4f9a259 4f9a260 4f9a263 4f9a265 4f9a283 4f9a311 4f9a373 4f9a376
        4f9a391 4f9a3a3 4f9a401 4f9a411 4f9a473 4f9a477 4f9a48b 4f9a1f1
        4f9a4c1 4f9a4c5 4f9a4c7 4f9a4eb 4f9a4f6""",
    "5403600": """540362b 540362e 540363c 540365a 5403673 5403688 540368c 54036b0
        54036b9 54036bd 54036c6 54036cd 54036d1 54036e5 54036e9 540371c
        5403739 5403756 540375a 540377d 54037cd 54037d1 54037d9 54037e0
        54037e4 54037f7 54037ff 5403851 5403892 5403a17 5403a1a 5403a74
        5403a77 5403aa8 5403ab3 5403ad4 5403ae3 5403aeb 5403b0c 5403b16
        5403b47 5403b5f 5403b6c 5403b76 5403b80 5403b83 5403b93""",
    "4e880e0": """4e881d3 4e88217 4e88234 4e8823b 4e8825d 4e88273 4e8827b 4e88287
        4e88290 4e882a4 4e882ac 4e882b1 4e882b5 4e882b9 4e882e2 4e882ee
        4e88327 4e88343 4e88356 4e8835d 4e88371 4e88375 4e8837e 4e88388
        4e88399 4e883e3 4e8842b 4e8843a 4e88450 4e88458 4e88469 4e8846e 4e88481
        4e88489 4e8848e 4e88491 4e88495 4e884b2 4e884f1 4e88507 4e88523
        4e88535 4e8853c 4e8854e 4e88552 4e8855b 4e88565 4e88576""",
    "4fa4110": """4fa4176 4fa417f 4fa41e5 4fa4210 4fa4219 4fa421c 4fa4231 4fa423b 4fa42e1
        4fa431c 4fa431e 4fa4364 4fa4369 4fa4382 4fa4390 4fa4393 4fa4400 4fa443f 4fa4756 4fa475b
        4fa4761 4fa4765 4fa479c""",
    "2673500": """2673555 26735aa 26735b4 26735cd 26735e5 26735e7 26735fc
        2673600 267360f 2673616 267361e 2673630 2673632""",
    "1d0e4d0": """1d0e5e2 1d0e60b 1d0e616 1d0e61a 1d0e62b 1d0e630 1d0e640
        1d0e644 1d0e659 1d0e6e2 1d0e784 1d0e791 1d0e796 1d0e79a""",
}
fde = dict(line.split()[:2] for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:])
for start, selected in sites.items():
    end = fde["0x" + start]
    out = subprocess.check_output(["objdump", "-dw", "-Mintel", "--start-address=0x" + start,
                                   "--stop-address=" + end, elf], text=True)
    rows = {line.split(":")[0].strip(): line.split(" <")[0] for line in out.splitlines() if "\t" in line}
    print("FDE", "0x" + start, end)
    for va in sorted(selected.split()):
        print(rows[va])
for line in subprocess.check_output(["readelf", "-Wr", elf], text=True).splitlines():
    if line.startswith("00000000064df508"):
        assert "memcpy@GLIBC_2.14" in line
        print(line)
        break
else:
    raise AssertionError("copy relocation missing")


def four(k, change_middle=False):
    # Positions, never payloads. Same selections in both halves at 0x5403642/36fd.
    a, b = (1, 0) if k[1] < k[0] else (0, 1)
    c, d = (3, 2) if k[3] < k[2] else (2, 3)
    low, high = k[c] < k[a], k[d] < k[b]
    x = a if low else (c if high else b)  # r14 / rbp
    y = d if high else (b if low else c)  # rdx / r10
    if k[y] < k[x] or (change_middle and k[y] == k[x]):
        x, y = y, x
    return [c if low else a, x, y, b if high else d]


bad = 0
for keys in product(range(4), repeat=4):
    expected = sorted(range(4), key=keys.__getitem__)
    assert four(keys) == expected, keys
    bad += four(keys, True) != expected
assert bad
print("four-row ranks: 256 stable, non-strict middle failures:", bad)

# Two independent heads/tails. Exercise every binary sorted half pair.
pairs = 0
for n in range(2, 33):
    h = n // 2
    for i, j in product(range(h + 1), range(n - h + 1)):
        keys = [0]*i + [1]*(h-i) + [0]*j + [1]*(n-h-j)
        l, r, u, v = 0, h, h-1, n-1
        result = [None]*n
        for t in range(h):
            left = keys[r] >= keys[l]
            right = keys[v] >= keys[u]
            result[t], result[n-1-t] = l if left else r, v if right else u
            l, r, u, v = l+left, r+(not left), u-(not right), v-right
        if n % 2:
            result[h] = l if l < u+1 else r
        assert result == sorted(range(n), key=keys.__getitem__), (n, i, j)
        pairs += 1
print("small merge: stable half pairs", pairs)

# For j previous back writes the store is at end - 24*(j+1).
# Check paired and odd reads in both partitions, modulo 64-bit addressing.
mask = (1 << 64) - 1
for count in range(417):
    reads = []
    for t in range(0, count & ~1, 2):
        reads.extend([-24-24*t, 24*(t ^ 0x1ffffffffffffffe)])
    if count & 1:
        reads.append(24*~(count-1))
    assert [x & mask for x in reads] == [(-24*(j+1)) & mask for j in range(count)]
print("back copy: 0..416 lengths stable, including singleton and odd tails")
# Force the special pivot store at every possible index. The equal
# partition has no smaller keys. Tags encode original wire positions.
trials = failures = 0
for n in (33, 64, 65, 66, 170, 171, 416):
    for pivot in range(n):
        for equal in (False, True):
            keys = [(i % 2 if equal else i % 3 - 1) for i in range(n)]
            keys[pivot] = 0
            scratch = [None] * n
            front = 0
            for i, key in enumerate(keys):
                take = equal if i == pivot else (key <= 0 if equal else key < 0)
                scratch[front if take else n-1-i+front] = i
                front += take
            restored = scratch[:front] + scratch[front:][::-1]
            expected = sorted(range(n), key=lambda i: keys[i] > 0 if equal else keys[i] >= 0)
            assert restored == expected
            trials += 1
            failures += scratch != expected
assert failures
print("pivot positions checked", trials, "omitting back reversal failures", failures)

# Check frozen one-duplicate frames directly, including the complete payload.
corpus = Path("src/node115-peers-response-set/tests/corpus.tsv")
cases = {row[0]: row[1:] for row in (line.split("\t") for line in corpus.read_text().splitlines())}
for n, storage in [(65, "small"), (66, "tree")]:
    name = f"n{n}-one-dup-kept{n-1}"
    frame, oracle = cases[name]
    raw = bytes.fromhex(frame)
    assert raw[4:7] == bytes([0, 1, n]) and len(raw) == 7 + 7*(n-1) + 9
    key = raw[8:12]
    assert raw[7:14] == b"\0" + key + b"\0\0"
    assert raw[-9:] == b"\0" + key + bytes.fromhex("01fb0903")
    prefix = [raw[a+1:a+5] for a in range(7, len(raw)-9, 7)]
    assert prefix == sorted(set(prefix))
    fields = dict(chunk.split("=") for chunk in oracle.split(";")[1:])
    assert fields["storage"] == storage and int(fields["kept"]) == n-1
    assert fields["rows"].split(",")[0] == key.hex() + ":1:777"
    assert int(fields["winners"].split(",")[0]) == n-1
    print(name, storage, key.hex(), "first=(0,0) last=(1,777) winner", n-1)
