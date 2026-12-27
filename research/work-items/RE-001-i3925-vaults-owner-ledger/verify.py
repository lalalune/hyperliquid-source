"""Re-derive every binary fact cited by ledger.tsv from node 115 (static)."""
import collections, csv, hashlib, re, runpy, struct
from pathlib import Path
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CLASSES = {"body", "derive", "decoder", "derive-unplaced", "action-type", "drop", "generic", "other", "open"}
peer = runpy.run_path(str(ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"))
data = peer["load_target"]()
assert hashlib.sha256(data).hexdigest() == SHA
extents = {r["start"]: r["end"] for r in peer["fde_extents"](data)[1] if r["section"] == ".text"}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def read(va, n):
    return peer["va_bytes"](data, va, n)


def relative_slots():
    off, = struct.unpack_from("<Q", data, 40)
    size, num = struct.unpack_from("<HH", data, 58)
    out = {}
    for i in range(num):
        s = struct.unpack_from("<IIQQQQIIQQ", data, off + i * size)
        if s[1] == 4:
            for at, info, add in struct.iter_unpack("<QQq", data[s[4]:s[4] + s[5]]):
                if info & 0xffffffff == 8:
                    out[at] = add
    return out


SLOT = relative_slots()
_facts = {}


def facts(start):
    """Direct or GOT-slot branch targets, and every rip-relative destination, of one FDE."""
    if start not in _facts:
        calls, refs = set(), set()
        for pc, n, op, arg in CS.disasm_lite(read(start, extents[start] - start), start):
            m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", arg)
            if m:
                va = pc + n + (1 if m[1] == "+" else -1) * int(m[2], 16)
                refs.add(va)
                if op in ("call", "jmp") and va in SLOT:
                    calls.add(SLOT[va])
            elif op in ("call", "jmp") and arg.startswith("0x"):
                calls.add(int(arg, 16))
        _facts[start] = calls, refs
    return _facts[start]


def text_at(va, n):
    try:
        return read(va, n)
    except Exception:
        return b""


def location(va):
    if va not in SLOT or len(text_at(va + 8, 16)) != 16:
        return ""
    n, line, _ = struct.unpack("<QII", text_at(va + 8, 16))
    return "%s:%d" % (text_at(SLOT[va], n).decode("latin1"), line) if 3 < n < 300 else ""


def holds(start, token):
    kind, _, value = token.partition(":")
    calls, refs = facts(start)
    if kind == "calls":
        return int(value, 16) in calls
    if kind == "caller":
        return int(value, 16) in extents and start in facts(int(value, 16))[0]
    if kind == "loc":
        return any(location(v).endswith(value) for v in refs)
    if kind == "loads":
        return any(SLOT.get(v) == int(value, 16) for v in refs)
    if kind == "vtable":
        return int(value, 16) in refs
    if kind == "key":
        return any(text_at(v, len(value)) == value.encode() for v in refs)
    if kind == "derive":
        want = value.encode()
        return any(text_at(p, len(want) + 1)[:len(want)] == want and text_at(p + len(want), 1) not in b"0123456789"
                   for v in refs for p in (v, SLOT.get(v)) if p)
    raise ValueError(token)


def check(row):
    start, end = int(row["start"], 16), int(row["end"], 16)
    if extents.get(start) != end or end - start != int(row["bytes"]) or row["class"] not in CLASSES:
        return False
    tokens = row["evidence"].split(";")
    return tokens[0].startswith("registry:") or all(holds(start, t) for t in tokens)


def shifted(token):
    kind, _, value = token.partition(":")
    if kind in ("caller", "calls", "loads", "vtable"):
        return "%s:%#x" % (kind, int(value, 16) + 1)
    if kind == "loc":
        return token + "0"
    if kind == "derive":
        return token.replace(" with ", " with 1")
    return token + "\x01"


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -B research/work-items/RE-001-i3925-vaults-owner-ledger/verify.py', 'node 115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'rows 426 extents equal .eh_frame, cited facts re-derived 293', 'action-type      compared  86   35962 B   uncompared  11   68300 B', 'body             compared  11    9699 B   uncompared   8   22794 B', 'decoder          compared  62  154173 B   uncompared  10   76973 B', 'derive           compared  83   41779 B   uncompared  23   27824 B', 'derive-unplaced  compared  10    3764 B   uncompared   0       0 B', 'drop             compared   6    2198 B   uncompared   6    3463 B', 'generic          compared  10   20685 B   uncompared  23   37082 B', 'other            compared   8    3396 B   uncompared  69   98315 B', 'controls: all 426 extended extents and all 293 altered facts rejected', '$ python3 -B research/work-items/RE-001-i3925-vaults-owner-ledger/callers.py 369a210 3714110 14ca350 46dba10 593e680', "0x369a210 size 434 risk||Per-user state lookup by address with eager LazyLock default, read as a token-keyed spot b slots ['0x64e6498:.got']", '    0x276209a call via 0x64e6498 in 0x2761fe0 774 UNREGISTERED', '    0x276262a call via 0x64e6498 in 0x2762570 774 UNREGISTERED', '    0x2a8901e call via 0x64e6498 in 0x2a88c90 1087 UNREGISTERED', '    0x2a8a39e call via 0x64e6498 in 0x2a8a360 658 UNREGISTERED', '    0x2c321de call via 0x64e6498 in 0x2c31c70 2536 UNREGISTERED', '    0x2c64baa call via 0x64e6498 in 0x2c64870 4362 UNREGISTERED', '    0x2f0eeca call via 0x64e6498 in 0x2f0eeb0 478 UNREGISTERED', '    0x38e60ca call via 0x64e6498 in 0x38e5d00 1964 UNREGISTERED', '    0x44a95da call via 0x64e6498 in 0x44a9430 895 vaults||vaults vault_amount (RE-007 i3925-b3 reconstruction; lead l1/src/vault/mod.rs)', '    0x539680a call via 0x64e6498 in 0x538cd30 44573 UNREGISTERED', '    0x53a162a call via 0x64e6498 in 0x5397b50 44573 UNREGISTERED', '    0x5492536 call via 0x64e6498 in 0x5492440 3027 UNREGISTERED', '    0x558945e call via 0x64e6498 in 0x55890d0 1087 UNREGISTERED', '    0x558989e call via 0x64e6498 in 0x5589510 1087 UNREGISTERED', '    0x55a22fe call via 0x64e6498 in 0x55a22c0 655 UNREGISTERED', '    0x55a258e call via 0x64e6498 in 0x55a2550 655 UNREGISTERED', '    0x55e3ca2 call via 0x64e6498 in 0x55e3770 4960 UNREGISTERED', '    0x276234f call via 0x64e6498 in 0x27622f0 630 UNREGISTERED', '    0x296b3ab call via 0x64e6498 in 0x296a390 11270 UNREGISTERED', '    0x2a8a037 call via 0x64e6498 in 0x2a8a000 851 UNREGISTERED', '    0x2bb30ab call via 0x64e6498 in 0x2bb2ec0 1247 UNREGISTERED', '    0x2be7dd7 call via 0x64e6498 in 0x2bdf8f0 46769 UNREGISTERED', '    0x2be8b6b call via 0x64e6498 in 0x2bdf8f0 46769 UNREGISTERED', '    0x2be9973 call via 0x64e6498 in 0x2bdf8f0 46769 UNREGISTERED', '    0x2c771f7 call via 0x64e6498 in 0x2c767d0 3312 UNREGISTERED', '    0x53950d3 call via 0x64e6498 in 0x538cd30 44573 UNREGISTERED', '    0x539fef3 call via 0x64e6498 in 0x5397b50 44573 UNREGISTERED', '    0x547d61b call via 0x64e6498 in 0x547d430 1247 UNREGISTERED', '    0x547dafb call via 0x64e6498 in 0x547d910 1247 UNREGISTERED', '    0x54b42eb call via 0x64e6498 in 0x54a9c70 51762 UNREGISTERED', "0x3714110 size 49 risk||Default of the per-user state value behind spot-state lookup 0x369a210 (0x3714110) slots ['0x64fb8b0:.data']", '    0x369766d lea via 0x64fb8b0 in 0x36961e0 11506 UNREGISTERED', '    0x369a385 lea via 0x64fb8b0 in 0x369a210 434 risk||Per-user state lookup by address with eager LazyLock default, read as a token-keyed spot b', '    0x2a86d0a lea via 0x64fb8b0 in 0x2a84e60 13374 UNREGISTERED', '    0x3697aea lea via 0x64fb8b0 in 0x36961e0 11506 UNREGISTERED', '    0x36995d6 lea via 0x64fb8b0 in 0x3699410 515 UNREGISTERED', '    0x369a35e lea via 0x64fb8b0 in 0x369a210 434 risk||Per-user state lookup by address with eager LazyLock default, read as a token-keyed spot b', '    0x369c016 lea via 0x64fb8b0 in 0x369be70 3476 UNREGISTERED', '    0x369c07e lea via 0x64fb8b0 in 0x369be70 3476 UNREGISTERED', '    0x2a8681f lea via 0x64fb8b0 in 0x2a84e60 13374 UNREGISTERED', '    0x369959c lea via 0x64fb8b0 in 0x3699410 515 UNREGISTERED', '    0x369b4f4 lea via 0x64fb8b0 in 0x369b360 744 UNREGISTERED', '    0x369b608 lea via 0x64fb8b0 in 0x369b360 744 UNREGISTERED', '    0x55838fc lea via 0x64fb8b0 in 0x5582180 12547 UNREGISTERED', '    0x5583eac lea via 0x64fb8b0 in 0x5582180 12547 UNREGISTERED', '    0x5586a0c lea via 0x64fb8b0 in 0x5585290 12547 UNREGISTERED', '    0x5586fbc lea via 0x64fb8b0 in 0x5585290 12547 UNREGISTERED', "0x14ca350 size 148 foundation||Finite f64 ratio clamp, shared helper reached through GOT slot 0x64e0058 from the oracle p slots ['0x64e0058:.got']", '    0x5472f3c pcmpeqb xmm0, xmmword ptr [rip - 0x501f304] in 0x5472d50 629 evm||HyperEvm::FieldVisitor::visit_str (RMP #3)', '    0x44807b9 call via 0x64e0058 in 0x447fe90 4671 UNREGISTERED', '    0x4480895 call via 0x64e0058 in 0x447fe90 4671 UNREGISTERED', '    0x44af279 call via 0x64e0058 in 0x44ae810 2769 UNREGISTERED', "0x46dba10 size 399 UNREGISTERED slots ['0x64e7878:.got']", '    0x2bdd46e call via 0x64e7878 in 0x2bdd3b0 1794 UNREGISTERED', '    0x54a465e call via 0x64e7878 in 0x54a45a0 1794 UNREGISTERED', '    0x54a4d6e call via 0x64e7878 in 0x54a4cb0 1794 UNREGISTERED', '0x593e680 size 573 staking||same compiled body as node115-fp-ser3-consensus-58dc9d0 (0x58dc9d0), but 4 of 14 callee/da slots []', '    0x4fff34d call 0x593e680 in 0x4ffef60 1886 foundation|vendored-crates|serde_json 1.0.154 PrettyFormatter collect_seq monomorph (0x4ffef60); element types are la', '$ python3 -B research/work-items/RE-001-i3925-vaults-owner-ledger/spot_read.py', '0x38e60bf lea rsi, [rsp + 0x150]', '0x38e60c7 mov rdi, r15', '0x38e60ca call qword ptr [rip + 0x2c003c8]', '0x38e60d0 mov r12, rax', '0x38e60d3 mov rax, rbp', '0x38e60d6 mov rbp, qword ptr [r12]', '0x38e60da cmp rbp, rax', '0x38e60dd jne 0x38e6162', '0x38e60e3 mov rax, qword ptr [r12 + 8]', '0x38e60e8 test rax, rax', '0x38e60eb je 0x38e61a1', '0x38e60f1 mov rcx, qword ptr [r12 + 0x10]', '0x38e60f6 mov rdx, qword ptr [rsp + 0x98]', '0x38e60fe movzx edi, word ptr [rax + 0x1c2]', '0x38e6105 mov r9d, edi', '0x38e6108 shl r9d, 5', '0x38e610c mov rsi, 0xffffffffffffffff', '0x38e6113 xor r8d, r8d', '0x38e6116 nop word ptr cs:[rax + rax]', '0x38e6120 mov r10, r9', '0x38e6123 add r10, r8', '0x38e6126 je 0x38e614f', '0x38e6128 cmp rdx, qword ptr [rax + rsi*8 + 0x170]', '0x38e6130 seta r10b', '0x38e6134 sbb r10b, 0', '0x38e6138 add r8, -0x20', 'result: BTreeMap root/height at +8/+0x10 of the returned value; 11 u64 keys at node+0x168 (loop index starts at -1), len u16 at node+0x1c2, so 11 values of 0x20 bytes fill node+0x8..0x168', '$ python3 -B research/work-items/RE-001-i3925-vaults-owner-ledger/enum_arms.py', '0x4d8eb62 order -> 0x4e0f020', '0x4d8ec28 default -> 0x57cf5d0', '0x4d8ecd2 governanceProposal -> 0x4e0bee0', '0x4d8ed8e twapOrder -> 0x4e0b870', '0x4d8ee5f setGlobal -> 0x4e0e2d0', '0x4d8ef22 spot -> 0x57cf5d0', '0x4d8efb3 createVault -> 0x4e0f970', '0x4d8f087 liquidation -> 0x4e0eeb0', '0x4d8f150 createSubAccount -> 0x4e0fa80', '0x4d8f205 cancel -> 0x4e0d8d0', '0x4d8f2c7 twapCancel -> 0x4e0d6f0', '0x4d8f390 delayed -> 0x4e0c590', '0x4d8f459 trailingStop -> 0x4e0f460', '0x4d8f521 validatorVote -> 0x4e0d420', '0x4d8f609 token -> 0x4e0c9c0', "0x5922bd0 writes inline keys ['err', 'ok', 'response', 'status']", 'result: 0x4d8ead0 is the msgpack writer of the 15-label success enum under the status/response envelope 0x5922bd0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    rows = list(csv.DictReader((HERE / "ledger.tsv").open(), delimiter="\t"))
    starts = [int(r["start"], 16) for r in rows]
    assert starts == sorted(set(starts))
    bad = [r["start"] for r in rows if not check(r)]
    assert not bad, bad
    total, tokens = collections.defaultdict(lambda: [0, 0, 0, 0]), 0
    for r in rows:
        i = 0 if r["compared"] == "yes" else 2
        total[r["class"]][i] += 1
        total[r["class"]][i + 1] += int(r["bytes"])
        assert not check(dict(r, end=hex(int(r["end"], 16) + 1)))
        if not r["evidence"].startswith("registry:"):
            for t in r["evidence"].split(";"):
                tokens += 1
                assert not holds(int(r["start"], 16), shifted(t)), (r["start"], t)
    print("node 115", SHA)
    print("rows", len(rows), "extents equal .eh_frame, cited facts re-derived", tokens)
    for k, v in sorted(total.items()):
        print("%-16s compared %3d %7d B   uncompared %3d %7d B" % (k, *v))
    print("controls: all", len(rows), "extended extents and all", tokens, "altered facts rejected")


if __name__ == "__main__":
    main()
