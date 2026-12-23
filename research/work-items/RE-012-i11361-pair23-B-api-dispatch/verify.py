#!/usr/bin/env python3
"""Static #115 service/refusal and EVM registration cross-check. Run from repo root."""
import csv
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "979e2fa219541d989738686f494d3d5c00d0d557"
PACKETS = Path("research/work-items")
FDE_INDEX = "work/index/node-115-fde.tsv"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
EVIDENCE = {}
FDE = {}
INPUTS = {}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source(path):
    data = subprocess.check_output(["git", "show", f"{BASE}:{path}"])
    INPUTS[path] = sha(data)
    return data.decode()


def inventory(path):
    data = (PACKETS / path).read_bytes()
    INPUTS[path] = sha(data)
    return json.loads(data)


def read(va, size):
    # readelf -SW: .text VA 0x1419300, offset 0x1418300; other used sections below.
    if 0x1419300 <= va and va + size <= 0x63f0a00:
        offset = va - 0x1000
    elif 0x63f3c20 <= va and va + size <= 0x64df248:
        offset = va - 0x2000
    else:
        assert va + size <= 0x1418254, hex(va)
        offset = va
    ELF.seek(offset)
    data = ELF.read(size)
    assert len(data) == size
    return data


def code(addr):
    end, fde = RANGES[addr]
    # Verify the indexed .eh_frame FDE's initial location and range in the ELF.
    rel, size = struct.unpack("<iI", read(fde + 8, 8))
    assert (fde + 8 + rel, size) == (addr, end - addr)
    data = read(addr, size)
    FDE[hex(addr)] = [hex(end), hex(fde), sha(data)]
    result = list(MD.disasm(data, addr))
    assert result[-1].address + result[-1].size == end, hex(addr)
    return result


def rip(i):
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return i.address + i.size + op.mem.disp
    return None


def ins(i):
    EVIDENCE[hex(i.address)] = f"{i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip()
    return hex(i.address)


def record_reloc(addr):
    target = SLOTS[addr]
    EVIDENCE[hex(addr)] = f"R_X86_64_RELATIVE {hex(target)}"
    return target


def jump(base, index):
    slot = base + 4 * index
    data = read(slot, 4)
    target = base + struct.unpack("<i", data)[0]
    EVIDENCE[hex(slot)] = f"{data.hex()} rel32 from {hex(base)} -> {hex(target)}"
    return target


def paths(dispatch, start):
    """Collect terminal stores. Assume calls return and preserve r13 (SysV)."""
    todo = [(start, None, None, ())]
    seen = set()
    found = {}
    while todo:
        pc, tag, setter, trace = todo.pop()
        key = (pc, tag, setter)
        if key in seen:
            continue
        seen.add(key)
        i = dispatch[pc]
        trace = trace + (pc,)
        if pc == 0x2975C0C:
            assert i.op_str == "qword ptr [r14], r13"
            found[tag] = (setter, trace)
            continue
        if i.op_str == "qword ptr [r14], 0x3a":
            found[58] = (pc, trace)
            continue
        if i.mnemonic in ("ret", "ud2"):
            continue
        if any(i.reg_name(r) in ("r13", "r13d", "r13w", "r13b") for r in i.regs_access()[1]):
            tag, setter = None, pc
            if (i.mnemonic == "mov" and i.op_str.split(",")[0] in ("r13d", "r13")
                    and i.operands[1].type == X86_OP_IMM):
                tag = i.operands[1].imm
        if i.mnemonic.startswith("j"):
            assert i.operands[0].type == X86_OP_IMM, hex(pc)
            todo.append((i.operands[0].imm, tag, setter, trace))
            if i.mnemonic == "jmp":
                continue
        todo.append((pc + i.size, tag, setter, trace))
    return found


def service_rows(http):
    old = inventory("RE-001-i11361-w20-info-request-evidence/measurements.json")
    table = inventory("RE-015-node115-info-api-dispatcher-map/dispatcher-map.json")
    assert old["target_sha256"] == SHA
    rust = source("src/info-api/src/request.rs").split("fn as_wire_name(", 1)[1].split("fn discriminant(", 1)[0]
    pairs = re.findall(r'Self::(\w+) => "(\w+)",', rust)
    body = http.split("fn handle_info_request(", 1)[1].split("fn handle_evm_rpc(", 1)[0]
    offset = http[:http.index("fn handle_info_request(")].count("\n") + 1
    mapping = {variant: k + offset for k, line in enumerate(body.splitlines())
               for variant in re.findall(r'InfoRequest(?:Kind)?::(\w+)', line)}
    fallback, = [k + offset for k, line in enumerate(body.splitlines()) if "requires state that is not loaded" in line]
    assert len(pairs) == len(table["arms"]) == len(old["rows"]) == 55
    service = {i.address: i for i in code(0x29738E0)}
    serializer = {i.address: i for i in code(0x2F00C30)}
    for pc in (0x29738FE, 0x2973988, 0x29754F8, 0x297555A, 0x2975C0C):
        ins(service[pc])
    assert rip(service[0x29738FE]) == 0x5FFF80 and rip(service[0x2973988]) == 0x600060
    rows = []
    for n, (variant, name) in enumerate(pairs):
        arm, prior = table["arms"][n], old["rows"][n]
        slot = 0x643A9E0 + 16 * n
        ptr = record_reloc(slot)
        size, = struct.unpack("<Q", read(slot + 8, 8))
        assert read(ptr, size).decode() == name == prior["request"]
        entry = jump(0x600060, n)
        assert hex(entry) == prior["handler"]["dispatcher_entry"] == arm["entry"]
        state = arm["states"]
        resume = jump(0x5FFF80, state[0]) if state else entry
        assert hex(resume) == prior["handler"]["resume_entry"]
        poll = prior["handler"]["outer_poll"] or prior["handler"]["embedded_poll"]
        if arm["vtables"]:
            vt, = arm["vtables"]
            assert hex(record_reloc(int(vt["vtable"], 16) + 24)) == poll
        if poll:
            code(int(poll, 16))
        # Use both edges, including pre-await checks on the initial variant path.
        first, resumed = paths(service, entry), paths(service, resume)
        assert set(resumed) <= set(first), (name, first.keys(), resumed.keys())
        index = prior["reply_layout"]["index"]
        success = None if n == 20 else index + 2
        assert set(first) - {57, 58} == {success}, (name, first.keys())
        assert (58 in first) == bool(state)
        setter = ins(service[first[success][0]])
        serializer_entry = jump(0x642598, index)
        assert hex(serializer_entry) == prior["reply_layout"]["entry"]
        call = serializer[int(prior["reply_layout"]["payload_loads_and_wrapper_call"][-1]["va"], 16)]
        assert call.mnemonic == "call" and call.operands[0].type == X86_OP_IMM
        wrapper = call.operands[0].imm
        assert hex(wrapper) == prior["reply_layout"]["wrapper"]
        code(wrapper)
        assert FDE[hex(wrapper)][2] == prior["reply_layout"]["wrapper_sha256"]
        ins(call)
        refusal = "-"
        if 57 in first:
            setter57, path = first[57]
            assert setter57 == 0x29754F8
            # Last conditional jump before the shared failure join. Snapshot has
            # later cleanup conditions, so use the explicit length comparison.
            j = (0x29739F7 if n == 0 else
                 [pc for pc in path[:path.index(setter57)]
                  if service[pc].mnemonic.startswith("j") and service[pc].mnemonic != "jmp"][-1])
            assert j in path
            refusal = ins(service[j])
            for pc in path:
                ins(service[pc])
        closures = prior["handler"]["timed_closures"]
        readers = prior["state_reads"]["readers"]
        for address in closures:
            code(int(address, 16))
        for reader in readers:
            code(int(reader["va"], 16))
            assert FDE[reader["va"]][2] == reader["sha256"]
        rows.append([n, name, hex(entry), poll or "-", index, hex(wrapper), setter, refusal,
                     "initial" if 57 in first and 57 not in resumed else "ready" if 57 in resumed else "-",
                     ",".join(closures) or "-", ",".join(r["va"] for r in readers) or "-",
                     mapping.get(variant, fallback), INFO.get(name, "unsupported / local 500")])
        assert (name in INFO) == (variant in mapping), name
    assert [r[0] for r in rows if r[7] != "-"] == [0,3,6,7,9,11,12,18,19,31,32,34,38,40,43]
    return rows


def regs():
    for root in (0x2A05F60, 0x2E375A0, 0x17512C0):
        seq = code(root)
        for k, i in enumerate(seq):
            if i.mnemonic != "lea" or not i.op_str.startswith("rdx, [rip"):
                continue
            length = None
            for x in seq[k+1:k+8]:
                if x.mnemonic == "mov" and x.op_str.startswith("ecx, ") and x.operands[1].type == X86_OP_IMM:
                    length = x
                if x.mnemonic == "call":
                    break
            if length is None or x.mnemonic != "call":
                continue
            n = length.operands[1].imm
            if not 4 < n < 64:
                continue
            name = read(rip(i), n)
            if name.startswith((b"eth_", b"web3_", b"net_")):
                ins(i)
                ins(length)
                ins(x)
                yield name.decode(), i, x


def rpc_rows(http):
    router = source("src/evm-rpc/src/method_router.rs")
    registered = re.findall(r'"((?:eth|net|web3)_\w+)"', router.split("pub const EVM_RPC_CORE_METHODS:", 1)[1].split("#[derive", 1)[0])
    source_lines = {name: line for line, text in enumerate(http.splitlines(), 1)
                    if ("=>" in text or "canonical_method ==" in text) and line < 1220
                    for name in re.findall(r'"((?:eth|net|web3)_\w+)"', text)}
    rows = []
    for method, lea, call in regs():
        assert call.operands[0].type == X86_OP_IMM
        reg = call.operands[0].imm
        seq = code(reg)
        descriptor, = [i for i in seq if i.mnemonic == "lea" and rip(i) and rip(i) + 40 in SLOTS]
        k = seq.index(descriptor)
        store, tag = seq[k+1:k+3]
        assert store.op_str == "qword ptr [rsp + 0x18], rax"
        assert tag.mnemonic == "mov" and tag.op_str in ("qword ptr [rsp + 8], 1", "qword ptr [rsp + 8], 0")
        mode = tag.operands[1].imm
        cb = record_reloc(rip(descriptor) + 40)
        for i in (descriptor, store, tag):
            ins(i)
        seq = code(cb)
        outer, inner = "-", "-"
        if mode:
            returned, = [i for i in seq if i.mnemonic == "lea" and rip(i)
                         and SLOTS.get(rip(i) + 24) in RANGES]
            ins(returned)
            poll = record_reloc(rip(returned) + 24)
            outer = hex(poll)
            seq = code(poll)
            # The same offset can describe unrelated tables. Require the
            # actual indirect poll call and the nearby rax LEA before it.
            indirect, = [i for i in seq if i.mnemonic == "call" and i.op_str == "qword ptr [rax + 0x18]"]
            j = seq.index(indirect)
            vt, = [i for i in seq[j-9:j] if i.mnemonic == "lea" and i.op_str.startswith("rax, [rip")
                   and SLOTS.get(rip(i) + 24) in RANGES]
            ins(vt)
            ins(indirect)
            target = record_reloc(rip(vt) + 24)
            code(target)
            inner = hex(target)
        else:
            direct = [i for i in seq if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM
                      and 0x2A10000 <= i.operands[0].imm < 0x2A30000]
            if direct:
                d, = direct
                ins(d)
                code(d.operands[0].imm)
                inner = hex(d.operands[0].imm)
        rows.append([method, hex(rip(lea)), hex(call.address), hex(reg), mode, hex(cb), outer,
                     inner, source_lines[method], RPC[method]])
    assert len(rows) == len(registered) == len(RPC) == 29
    assert [row[0] for row in rows] == registered
    assert len(set(registered)) == 29 and set(registered) == set(source_lines)
    return rows
# Descriptions are manual readings of the pinned source, not assertions about native state.
INFO = {
    "fileSnapshot": "Peer gate then L4 orders and height; no detailed rows or referrer export",
    "meta": "Main only, built-in market tiers and no custom tables",
    "spotMeta": "No tokens and no debug details",
    "clearinghouseState": "Main markets, user balances, positions, leverage and time",
    "spotClearinghouseState": "Spot tokens and user balances; ignores ignorePortfolioMargin",
    "openOrders": "Main or ALL_DEXS resting orders by user; incomplete trigger state",
    "exchangeStatus": "Engine time; no special-status deadline",
    "frontendOpenOrders": "Main or ALL_DEXS frontend resting orders by user; incomplete trigger state",
    "activeAssetData": "Requires perp markets and user/coin projection",
    "maxMarketOrderNtls": "Constant without engine read",
    "vaultSummaries": "Fresh vault projection, leader filter and local clock cutoff",
    "userVaultEquities": "Valued vault positions for user; missing inputs can fail",
    "leadingVaults": "User-led vaults",
    "extraAgents": "Named agents and expiry by user",
    "subAccounts": "Main markets, owner rows and nested user state",
    "subAccounts2": "Main markets and owner rows; no multi-DEX ledger",
    "userFees": "Trading fee tiers and user state; incomplete trial, referral and staking inputs",
    "userRateLimit": "User action usage and rate budget",
    "delegations": "Delegation rows by user",
    "delegatorSummary": "Stake and pending withdrawals by user",
    "maxBuilderFee": "User approval for builder, else zero",
    "userToMultiSigSigners": "Threshold and members by user, else null",
    "userRole": "Known agent, vault or sub-account; other roles unsupported",
    "perpDexLimits": "Configured Main only, returns null",
    "marginTable": "Configured Main, built-in IDs through 49",
    "perpDexs": "Configured Main only, single null row",
    "allPerpMetas": "Main only, same built-in constraints as meta",
    "perpDexStatus": "Main markets and trading aggregate net deposit",
    "approvedBuilders": "Builder addresses by user",
}

RPC = {
    "eth_chainId": "Engine chain, hex",
    "net_version": "Engine chain, decimal",
    "web3_clientVersion": "Engine chain display",
    "eth_blockNumber": "Engine latest height",
    "eth_syncing": "Constant false",
    "eth_gasPrice": "Latest regular parent quote or internal error",
    "eth_bigBlockGasPrice": "Latest big-block parent quote or internal error",
    "eth_usingBigBlocks": "User flag",
    "eth_maxPriorityFeePerGas": "Constant 0x0",
    "eth_getBalance": "Tip-block guard and account balance",
    "eth_getBlockByNumber": "Pending null; EVM block then local digest fallback before missing-height error",
    "eth_getBlockByHash": "EVM block by hash or null",
    "eth_getBlockTransactionCountByNumber": "Pending null; EVM block tx count or missing-height error",
    "eth_getBlockTransactionCountByHash": "EVM block tx count by hash or null",
    "eth_getTransactionByHash": "Indexed transaction projection or null",
    "eth_getTransactionByBlockNumberAndIndex": "Pending or index miss null; missing-height error",
    "eth_getTransactionByBlockHashAndIndex": "Hash and index projection or null",
    "eth_getTransactionReceipt": "Indexed receipt or null; projection can fail",
    "eth_getBlockReceipts": "Pending or hash miss null; numeric missing-height error",
    "eth_getTransactionCount": "Tip-block guard, account nonce then user nonce then zero",
    "eth_getCode": "Tip-block guard, code or empty",
    "eth_getStorageAt": "Tip-block guard, slot or zero",
    "eth_getLogs": "Filter, block range, permit and local scan; no per-client range charge",
    "eth_call": "Parse then permit and local EVM execution",
    "eth_estimateGas": "Parse then shared permit and local EVM estimation",
    "eth_getSystemTxsByBlockNumber": "Pending null; system tx projection or missing-height error",
    "eth_getSystemTxsByBlockHash": "System tx projection by hash or null",
    "eth_sendRawTransaction": "Parameter checks and error only; no public forwarding",
    "eth_feeHistory": "Range admission then empty result or local history computation",
}


def anchors():
    """Instruction witnesses for the shared path and the concrete refusal tests."""
    checks = {
        0x29738E0: [0x29739B7, 0x29739BE, 0x29739D8, 0x29739DE, 0x29739F3, 0x29739F7,
                    0x2973A5E, 0x2973A64, 0x2976AAF, 0x29742E0, 0x29747B5, 0x29747BA,
                    0x29747BD, 0x29747C0, 0x29747C2],
        0x2E3ED10: [0x2E401F7, 0x2E4021A, 0x2E4021D, 0x2E40225, 0x2E40229, 0x2E403EE,
                    0x2E403F2, 0x2E403F4, 0x2E40406, 0x2E404CB, 0x2E40726, 0x2E40729,
                    0x2E4072B, 0x2E40827, 0x2E4082B, 0x2E40830, 0x2E40835, 0x2E40B0E, 0x2E40B10],
        0x2B92590: [0x2B925A9, 0x2B925AC, 0x2B925B1, 0x2B925B3, 0x2B925B8],
        0x2E4A270: [0x2E4A2C4, 0x2E4A2CB, 0x2E4A2F8],
        0x297B760: [0x297B77B, 0x297B798],
        0x297BB50: [0x297BB6E, 0x297BB8B, 0x297BB92],
        0x297ACC0: [0x297ACFB, 0x297AD01],
        0x2968470: [0x29684B4],
        0x297C430: [0x297C476, 0x297C50B],
        0x297AE90: [0x297AEAC, 0x297AEB0, 0x297AEC9, 0x297AF05, 0x297AF0A, 0x297AF11],
        0x2A3D9C0: [0x2A3DAFB, 0x2A3DAFF, 0x2A3DB21, 0x2A3DC01, 0x2A3DC2A, 0x2A3DC83, 0x2A3DD8B],
        0x2B7C4B0: [0x2B7C4F3, 0x2B7C4FC, 0x2B7C500, 0x2B7C502, 0x2B7C50C, 0x2B7C50F,
                    0x2B7C521, 0x2B7C52C, 0x2B7C531, 0x2B7C5B3, 0x2B7C62A, 0x2B7C62F],
        0x446AF70: [0x446AF81, 0x446AF84, 0x446AFC0, 0x446AFC8, 0x446AFD2, 0x446AFE2,
                    0x446B00B, 0x446B011, 0x446B015],
        0x2E38640: [0x2E38F95, 0x2E38F99, 0x2E38F9D, 0x2E38FA3, 0x2E38FA6, 0x2E39044, 0x2E3913B],
    }
    for fde, vas in checks.items():
        seq = {i.address: i for i in code(fde)}
        for pc in vas:
            ins(seq[pc])
        for pc in vas:
            if seq[pc].mnemonic == "cmp":
                ins(seq[pc+seq[pc].size])
    assert record_reloc(0x6441E98) == 0x29738E0
    assert record_reloc(0x64E8930) == 0x2F00C30
    assert record_reloc(0x64E6A68) == 0x446AF70
    assert read(0x459F48, 4) == b"null"
    assert read(0x452990, 16) == struct.pack("<QQ", 2, 0)
    assert read(0x2B7C502 + 2, 8) == b"ALL_DEXS"


def tsv(header, rows):
    return "\n".join(["\t".join(header)] + ["\t".join(map(str, row)) for row in rows]) + "\n"


def replay():
    http = source("src/hl-node/src/http_server.rs")
    info = service_rows(http)
    rpc = rpc_rows(http)
    anchors()
    meta = {
        "target_sha256": SHA, "reference_commit": BASE, "inputs": INPUTS,
        "info": {"requests": len(info), "local_success_arms": len(INFO), "fallback": len(info)-len(INFO),
                 "initial_only_error": sum(r[8] == "initial" for r in info),
                 "ready_error": sum(r[8] == "ready" for r in info)},
        "rpc": {"methods": len(rpc), "tag_0": sum(r[4] == 0 for r in rpc),
                "tag_1": sum(r[4] == 1 for r in rpc), "projected_handlers": sum(r[7] != "-" for r in rpc)},
        "synchronized_verified": 0, "gates_requested": 0,
        "fde_end_fde_address_sha256": FDE, "instruction_and_data_witnesses": EVIDENCE,
    }
    return {
        "info.tsv": tsv("arm request entry poll reply_index wrapper tag_setter failure_branch failure_stage timed_closure candidate_reader baseline_line baseline_state".split(), info),
        "evm.tsv": tsv("method literal registration_call registration_fde tag callback outer_poll inner_poll_or_direct baseline_line baseline_state".split(), rpc),
        "records.json": json.dumps(meta, indent=2, sort_keys=True) + "\n",
    }


def controls(result):
    # Change only decoded data copies. A skipped initial edge would leave the
    # resume evidence intact, demonstrating the difference between the scans.
    service = {i.address: i for i in code(0x29738E0)}
    for name, pc, data, entry in [
        ("bypass snapshot length check", 0x29739F7, "e966310000", 0x2973998),
        ("mislabel error as success", 0x29754F8, "41bd0c000000", 0x2974001),
    ]:
        changed = dict(service)
        changed[pc] = next(MD.disasm(bytes.fromhex(data), pc))
        assert 57 in paths(service, entry) and 57 not in paths(changed, entry)
        print("rejected", name)
    http = source("src/hl-node/src/http_server.rs")
    for slot, other in [(0x64509C0, 0x64508A0), (0x6445688, 0x6445650)]:
        old = SLOTS[slot]
        SLOTS[slot] = SLOTS[other]
        try:
            mutated = rpc_rows(http)
            assert tsv(result["evm.tsv"].splitlines()[0].split(), mutated) != result["evm.tsv"]
            print("rejected substituted relocation", hex(slot), "->", hex(SLOTS[other]))
        finally:
            SLOTS[slot] = old


if __name__ == "__main__":
    if not __debug__ or sys.argv[1:] not in ([], ["--write"]):
        sys.exit("usage: python3 -B verify.py [--write] (assertions required)")
    with open(FDE_INDEX) as f:
        RANGES = {int(row["start_va"], 16): (int(row["end_va"], 16), int(row["fde_va"], 16))
                  for row in csv.DictReader(f, delimiter="\t")}
    with TARGET.open("rb") as ELF:
        assert hashlib.file_digest(ELF, "sha256").hexdigest() == SHA
        SLOTS = {a: c for a, b, c in struct.iter_unpack("<QQq", read(0x6BE8, 0x163CC8)) if b == 8}
        result = replay()
        print(f"static control run for #115 {SHA}")
        controls(result)
    print(f"{HERE.name} #115 {SHA} source {BASE}")
    for name, data in result.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_text(data)
        assert path.read_text() == data, name
        print(name, sha(data.encode()))
    record = json.loads(result["records.json"])
    print("info", record["info"])
    print("rpc", record["rpc"])
    print("checked FDE records", len(FDE))
