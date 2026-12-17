"""RE-010 #3919. Static ELF VA excerpts and operand consistency controls."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
import sys

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = sha256(data).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print("RE-010 #3919", digest, node)
print(sys.version.split()[0], check_output(["objdump", "--version"], text=True).splitlines()[0])
for option, keys in [("-SW", [".text ", ".rodata "]),
                     ("-rW", ["000000000" + x for x in "64df508 64e5ab0 64e9638 64e5b40 64e4f70".split()])]:
    for line in check_output(["readelf", option, node], text=True).splitlines():
        if any(k in line for k in keys):
            print(line)

# Selected instruction starts within indexed unwind ranges. No target execution.
groups = """
2c3cb80 2c3ccf8 2c3ccfd 2c3cd21 2c3cd38 2c3cd42 2c3cd47 2c3cd50 2c3cd5b

23ea310 23ea31a 23ea8f3 23ea90b 23eafcd 23eafd5 23eb005 23eb00d 23eb020 23eb023

23ebea0 23ebebd 23ecf5c 23ecf67 23ecf6d 23ecf75 23ed0b4 23ed0f9 23ed10d 23ed12f 23ed134
    23ed13c 23ed144 23ed193 23ed1a5 23ed1b0 23ed1bb 23ed1c1 23ed1c6 23ed1ce 23ed1d1
    23ed233 23ed682 23ed6a2 23ed6a9 23ed6b6 23ed6be 23ed6c7 23edad3 23edadb 23edae0
    23edae8 23edbc9 23edbd1 23edbd9 23edbde 23f012d 23f0135 23f013d 23f0145 23f0175
    23f019a 23f01a3 23f01c2 23f01ca

23f5460 23f5474 23f54a8 23f553f 23f5544 23f5577 23f557f 23f558c 23f5747 23f5756 23f5a13
    23f5a83 23f5a88 23f5a90 23f5a98 23f5aa0 23f5aa2 23f5aac 23f5abc 23f5ac1 23f5b90
    23f5b98 23f5ba0 23f5ba5 23f5bc5 23f5ccc 23f5cdc 23f5ce4 23f5d09 23f5d6a 23f5d6f
    23f5d74 23f5fea 23f60b1 23f60b9 23f60be 23f60c6 23f60db 23f6180 23f6188 23f618d
    23f61f2 23f6200 23f620d 23f6222 23f624d 23f6252 23f6259 23f6264 23f6272 23f6279 23f6281 23f6289
    23f6291 23f6296 23f62a4 23f62ac

22efec0 22efed1 22eff3a 22eff3e 22eff45 22eff68 22effc5 22effd2 22effe8 22f0000 22f000f
    22f0033 22f00f8 22f00fc 22f0106 22f0110 22f0120 22f0144 22f0150 22f0174 22f021a
    22f0221 22f0228 22f0234 22f023f 22f0245

44859a0 44859c0 44859c7 44859e9 44859f0 4485a78 4485af2 4485af4 4485b28 4485b6d 4485b71
    4485b7e 4485b8d 4485b9a 4485d0f 4485d17 4485d1f 4485d26 4485d32 4485d51 4485d61
    4485d69 4485d6e 4485d76 4485d7e 4485dd1 4485df4 4486052 4486056 448605e 4486085
    4486249 4486276 448627d 4486285 4486287 44862a2 44862ab 4486320 4486324 448632c
    4486334 448637d 4486392 448639e

42020f0 42020fa 4202101 420233a 4202342 4202346 420234a 420234e 4202358 4202361

3c15ba0 3c15bd1 3c15bd5 3c15bd9 3c15bdd 3c15c77 3c15cdd 3c15ce9 3c15cee 3c15cf0 3c15df1
    3c15df8 3c15e01 3c15e65 3c15e91 3c15f16 3c15f1e 3c15f25 3c15f2e 3c15f4e 3c15f56
    3c15f8a 3c15fac 3c15fb4 3c15fbd 3c15fc4 3c15ff5 3c16000 3c16045 3c1606b 3c1606e
    3c160ae 3c160c5 3c160cb 3c160d0 3c160d9 3c160de 3c1626f 3c16293 3c16298 3c162a0
    3c162a5 3c162ae 3c162b3 3c163ec 3c163f4 3c164c9 3c164d2 3c164db 3c164df 3c164e4
    3c164f0 3c164fc 3c16500 3c16504

3c154d0 3c154d0 3c154d2 3c154d4 3c154d6 3c15546 3c15563 3c15575 3c155bd 3c155e8 3c15793
    3c157ec 3c157f0 3c157f4 3c157f8

276d4d0 276d4fe 276d510 276d5d3 276d5db 276d64e 276d6a7 276d6ce 276d6db 276d6e6 276d899
    276d8ee 276d8f6 276d908 276d92c 276d999 276d9e3 276da24 276da29 276da4b 276daa2 276daa7 276dad3 276db07 276db2e
    276db46 276db4c 276db76 276dba0 276dc0a 276dc4c 276dcbc 276dd0e 276dd13 276dd3e
    276dd72 276dd99 276ddb1 276ddb6

2370c80 2370d32 2370d3c 2370d45

294b130 294b17c 294b187 294b196 294b1cc 294b1d4 294b1d7 294b1fa 294b261 294b2db 294b2e3 294b2e6 294b2ed 294b312 294b31d

296d3c0 296d3d4 296d3d7 296d3de 296d537 296d546 296d553 296d55f 296d594 296d5a0 296d5c6
    296d600 296d609 296d61b 296d709 296d712 296d716 296d71a 296d725 296d733

2419810 241985d 24198aa 24198b1 24198f0 2419910 2419919 2419921 241995a 241996c 2419973
    241997a 2419bce 2419c2b 2419c34 2419c4c 2419ca3 2419cbd 2419ccb 2419e69 2419e79 2419cb0 2419cb4 2419cc5 2419d32
    2419d89 2419db2 2419e04 2419ed4 2419edc 2419ee0 2419ee5

44896f0 448972c 4489738 448973b 4489b10 4489b30 4489b34 4489b38 4489b3e 4489b71 4489ba9
    4489be5 4489bfa 4489bb7 4489bbe 4489c32 4489c82 4489c88 4489c99 4489cf9 4489d09
    4489d11 4489d21 4489d47 4489d52 4489d80 4489d83

46a6860 46a6895 46a68d8 46a68dd 46a68e0 46a68e3 46a68ec 46a6947 46a6950

3c1a3f0 3c1a4d4

3c1ae50 3c1af52 3c1af56 3c1af62 3c1b11d 3c1b12d 3c1b134 3c1b13a 3c1b146 3c1b16a 3c1b17e
    3c1b1d3 3c1b1e6 3c1b1f2 3c1b209 3c1b217 3c1b234 3c1b277 3c1b27a 3c1b29b 3c1b2f3
    3c1b2ff 3c1b30d 3c1b315

3c1a250 3c1a250 3c1a253 3c1a32f 3c1a340 3c1a344 3c1a37c 3c1a38c
"""
ends = dict(line.split()[:2] for line in Path("work/index/node-115-fde.tsv").read_text().splitlines())
code = {}
for group in groups.strip().split("\n\n"):
    start, *sites = group.split()
    end = ends["0x" + start]
    print("FDE", start, end)
    raw = check_output(["objdump", "-dw", "-Mintel", "--start-address=0x"+start,
                        "--stop-address="+end, node], text=True)
    for line in raw.splitlines():
        fields = line.split("\t")
        if len(fields) == 3 and fields[0].strip()[:-1] in sites:
            addr = fields[0].strip()[:-1]
            code[addr] = bytes.fromhex(fields[1])
            print(addr, code[addr].hex(), fields[2].split(" <")[0].strip())
    if set(sites) - code.keys():
        raise ValueError(set(sites) - code.keys())


def disp(site):
    return int.from_bytes(code[site][-4:], "little", signed=True)


def constant(site):
    va = int(site, 16) + len(code[site]) + disp(site)
    return unpack_from("<d", data, va)[0]


def layout():
    tag = disp("276db07")
    table = 0x241996c + len(code["241996c"]) + disp("241996c")
    assert tag == disp("276dd72") == 8
    assert table + unpack_from("<i", data, table + 4*(tag-2))[0] == 0x2419c2b
    for side, site in enumerate(("276dad3", "276dd3e")):
        assert code[site][-1] == side
        assert int.from_bytes(code[site][-5:-1], "little") - disp("276daa7") == disp("2419c2b") - disp("2419919")
    assert disp("23f6252") - disp("23f5fea") == disp("44859e9") == 0x274
    for side, store in enumerate(("23f60b1", "23f6180")):
        assert disp(store) - disp("23f5fea") == side*disp("448972c") + disp("4485b8d")
    assert disp("4486287") - disp("4485d51") == code["3c164e4"][-1] == code["46a6895"][-1]
    assert code["4489c99"][-1] == code["4486320"][-1] + code["3c164e4"][-1]
    assert code["296d71a"][-1] == code["4489c99"][-1]
    assert code["296d733"][-1] == code["4486320"][-1] + code["3c1b13a"][-1]


layout()
print("tag 8 -> 2419c2b, side offsets, builder amount and destination agree")
for site in ("276dad3", "276dd3e", "23f6252", "4486287", "296d71a", "296d733"):
    original = code[site]
    code[site] = original[:-1] + bytes([original[-1] ^ 1])
    try:
        layout()
    except AssertionError:
        print("rejected", site, code[site].hex())
    else:
        raise ValueError(site)
    code[site] = original

den = constant("3c15f4e")
scale = disp("46a68d8")
assert den == constant("3c1b17e") == 100000 and scale == 100
print("binary64 denominator", den, "scale", scale)
# Synthetic small finite products, no trial, no referral. Factor is conditional
# on a successful 3c154d0 return. Use exact binary fractions for base rates.
for n, fee, factor in [(100000, 13, 0), (100000, 1, 0), (102400, 0, .25),
                       (102400, 13, .25), (1000000000, 13, 0)]:
    for role, rate in [("maker", -1/4096), ("taker", 1/2048)]:
        base = int(rate*n)
        direct = int((fee/den)*n)
        debit = max(base, 0) + direct
        pool = direct + int(max(base, 0)*factor)
        total = pool*scale
        rows = [int((num/den)*total) for num in (29000, 33333)]
        payouts = [*rows, total-sum(rows)]
        print(role, n, fee, factor, "base/direct/debit/rebate/pool", base, direct,
              debit, max(-base, 0), pool, "payouts", *payouts)
        print("alternatives integer-direct, integer-row1, split-first-row1, shrinking-row2",
              fee*n//int(den), total*29//100, int(.29*pool)*scale,
              int((33333/den)*(total-rows[0])))
