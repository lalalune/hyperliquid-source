"""Re-derive the static claims of this packet from node #115 (never executed). Exit 1 on any mismatch.

    python3 -B verify.py
"""
import hashlib
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-state-encoders'))
import engine  # noqa: E402

EXPECTED_PACKET_JSON_EXACT = {'id': 'i3906-tld', 'configurations': [{'name': 'units16', 'units': 16}, {'name': 'units16-named', 'units': 16, 'features': 'named-result'}], 'rules': [{'symbol': 'file_mod_time_tracker.*load_or_default', 'label': 'FileModTimeTracker<T>::load_or_default (base file_mod_time_tracker.rs:119:17), value type a layout stand-in', 'component': 'foundation'}, {'symbol': 'base1u14read_from_file(17h|$)', 'label': 'node115-base read_from_file::<EvmRpcConfig> (is_file, MessagePack or JSON), field names from the node visitor strings (round 7)', 'component': 'foundation'}], 'offset_data': True}

def packet_json_exact_mismatch(value):
    return None if value == EXPECTED_PACKET_JSON_EXACT else 'packet.json'

EXPECTED_ORDERS_LOG_EXACT = ['permpmvcelit h8168a9fa5d4bee45E 1087 node 1087 DIFF check None 6', 'permpmveclit hf739533e6e3245b2E 1066 node 1087 DIFF check None 19', 'permpmcvelit hbb5960e26fffde23E 1087 node 1087 DIFF check None 12', 'permpmcevlit h689e1fd80d9274f1E 1069 node 1087 DIFF check None 15', 'permpmevclit h3c40ea39bd8dc2ddE 1048 node 1087 DIFF check None 26', 'permpmecvlit heb682d9c72f0222bE 1048 node 1087 DIFF check None 26', 'permpvmcelit ha32816b6b4697b3cE 1087 node 1087 DIFF check None 14', 'permpvmeclit hc1ee1a57c15263f5E 1066 node 1087 DIFF check None 27', 'permpvcmelit h907ab71ecf3aed19E 1087 node 1087 DIFF check None 14', 'permpvcemlit h426ad92ae194d73fE 1072 node 1087 DIFF check None 12', 'permpvemclit h50c9577664856c23E 1051 node 1087 DIFF check None 25', 'permpvecmlit h2a03844de22f472bE 1051 node 1087 DIFF check None 25', 'permpcmvelit h9fee14a3d1f339f9E 1087 node 1087 DIFF check None 14', 'permpcmevlit h10d9a70fb75904b1E 1069 node 1087 DIFF check None 21', 'permpcvmelit h55ab45b961f29633E 1087 node 1087 DIFF check None 20', 'permpcvemlit hd04da39fa5e310f6E 1072 node 1087 DIFF check None 18', 'permpcemvlit h78453b536c1cff36E 1054 node 1087 DIFF check None 19', 'permpcevmlit h508d7640e54682f0E 1054 node 1087 DIFF check None 21', 'permpemvclit hbca1ee3f80100db2E 1033 node 1087 DIFF check None 34', 'permpemcvlit h20dc4332f94ebcbdE 1033 node 1087 DIFF check None 32', 'permpevmclit hf16496b8302e382aE 1033 node 1087 DIFF check None 34', 'permpevcmlit hc3b755697b33b592E 1033 node 1087 DIFF check None 32', 'permpecmvlit h423258ef2975c7c4E 1033 node 1087 DIFF check None 30', 'permpecvmlit hdd45312700e7a1eeE 1033 node 1087 DIFF check None 32']

def orders_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_ORDERS_LOG_EXACT else 'orders.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if packet_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'packet.json'))):
    raise AssertionError('packet.json exact mismatch')
if orders_log_exact_mismatch(open(_exact_dir / 'orders.log').read().splitlines()):
    raise AssertionError('orders.log exact mismatch')


SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = engine.S.NODE.read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
image = engine.Image(data)
md = Cs(CS_ARCH_X86, CS_MODE_64)
failures = []


def check(what, ok):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok:
        failures.append(what)


def insns(start):
    return list(md.disasm(image.body(start), start))


def target(x):
    """Absolute target of a rip-relative operand or a direct branch."""
    m = re.search(r'rip ([+-]) (0x[0-9a-f]+)', x.op_str)
    if m:
        return x.address + x.size + (1 if m.group(1) == '+' else -1) * int(m.group(2), 16)
    m = re.fullmatch(r'0x[0-9a-f]+', x.op_str)
    return int(x.op_str, 16) if m else None


def callers(callee):
    """Direct E8 call sites in .text."""
    sec = next(s for s in image.sections if s['name'] == '.text')
    lo, hi = sec['offset'], sec['offset'] + sec['size']
    base = sec['address'] - sec['offset']
    out = []
    for m in re.finditer(rb'\xe8', data[lo:hi]):
        o = lo + m.start()
        if base + o + 5 + struct.unpack_from('<i', data, o + 1)[0] == callee:
            out.append(base + o)
    return out


def qword(va):
    return image.slots.get(va, struct.unpack('<Q', image.at(va, 8))[0])


def location(va):
    n, line, col = struct.unpack('<QII', image.at(va + 8, 16))
    return '%s:%d:%d' % (image.at(qword(va), n).decode(), line, col)


# Extents: complete .eh_frame FDEs.
for start, end in [(0x57d1dc0, 0x57d21ff), (0x57d2200, 0x57d25d4), (0x57d25e0, 0x57d27c8)]:
    check(f'FDE {start:#x}..{end:#x} ({end - start} B)', image.ends.get(start) == end)

# Callers.
check('0x57d1dc0 has one direct caller, 0x5a72115', callers(0x57d1dc0) == [0x5a72115])
check('0x57d2200 has one direct caller, 0x5644e73', callers(0x57d2200) == [0x5644e73])
check('0x57d25e0 is called from 0x56450c3 and from 0x57d2392 inside 0x57d2200', callers(0x57d25e0) == [0x56450c3, 0x57d2392])

# The heartbeat call site: name, Location and the create byte of the by-value spec.
pre = list(md.disasm(image.at(0x5a720f6, 0x24), 0x5a720f6))
check('0x5a720f6 stores create = 1 at spec+0x18 (rsp+0x118, spec at rsp+0x100)', pre[0].mnemonic == 'mov' and pre[0].op_str == 'byte ptr [rsp + 0x118], 1')
check('0x5a720fe passes Location 0x64b8d08 in rdx', target(pre[1]) == 0x64b8d08 and pre[1].op_str.startswith('rdx'))
check('Location 0x64b8d08 = node/src/consensus/heartbeat_tracker.rs:59:39', location(0x64b8d08) == 'node/src/consensus/heartbeat_tracker.rs:59:39')
name = qword(0x64b89c0)
check('0x64b89c0 is the &str heartbeat_jailing_config', name is not None and image.at(name, 24) == b'heartbeat_jailing_config'
      and qword(0x64b89c8) == 24)

# Body of 0x57d1dc0.
body = insns(0x57d1dc0)
ops = [x.mnemonic + ' ' + x.op_str for x in body]
calls = [(x.address, target(x), '[' in x.op_str) for x in body if x.mnemonic == 'call']
got = {t: image.slots.get(t) for _, t, ind in calls if ind}
check('rdx (the caller Location) is kept in rbp: unwrap_failed gets it in r8, the writer in rcx',
      ops[7] == 'mov rbp, rdx' and 'mov r8, rbp' in ops and 'mov rcx, rbp' in ops)
check('regular-file test through GOT 0x64e0950 -> 0x1500d20', got.get(0x64e0950) == 0x1500d20)
check('modification time through GOT 0x64e0a10, report through GOT 0x64e0b18',
      0x64e0a10 in got and 0x64e0b18 in got)
direct = sorted({t for _, t, ind in calls if not ind})
check('direct calls: writer 0x50dd6e0, reader 0x50dce20 and _Unwind_Resume only (the loader is inlined; no call to 0x57d25e0)',
      direct == [0x50dce20, 0x50dd6e0, 0x63f0a50])
check('default value 0.15 (0x3fc3333333333333) written 3 times, flag byte 1 with it',
      sum('0x3fc3333333333333' in o for o in ops) == 3)
check('interval 5.0 (0x4014000000000000) on 3 routes', sum('0x4014000000000000' in o for o in ops) == 3)
check('epoch stamp 0xf6401a on the two fallback routes', sum('0xf6401a' in o for o in ops) == 2)
locs = {target(x) for x in body if x.mnemonic == 'lea' and target(x) in (0x64b0c00,)}
check('report Location 0x64b0c00 = base/src/file_mod_time_tracker.rs:119:17', locs == {0x64b0c00}
      and location(0x64b0c00) == 'base/src/file_mod_time_tracker.rs:119:17')
check('template 0x43dc01 (could not load file, using default value. Error: ) referenced',
      any(target(x) == 0x43dc01 for x in body) and b'could not load file, using default value. Error: ' in image.at(0x43dc01, 60))
check('build-mode Once state 0x64f01d8 read directly (not through the GOT) twice',
      sum(x.mnemonic == 'mov' and target(x) == 0x64f01d8 for x in body) == 2)
check('three Once::call_once_force routes through GOT 0x64df9f0', sum(t == 0x64df9f0 for _, t, _ in calls) == 3)
# Error-route store order, the residual of the rebuild.
err = [x for x in body if 0x57d1ff6 <= x.address < 0x57d2040]
order = [re.search(r'\[rbx(?: \+ (0x[0-9a-f]+|\d+))?\]', x.op_str) for x in err if x.mnemonic in ('mov', 'movabs') and '[rbx' in x.op_str]
check('error route stores: path, interval, gate, mtime, value, error (offsets 0,8,0x10,0x28,0x30,0x50,0x48,0x18,0x20,0x40)',
      [int(m.group(1) or '0', 0) for m in order] == [0, 8, 0x10, 0x28, 0x30, 0x50, 0x48, 0x18, 0x20, 0x40])

# The same function for GossipConfig calls the out-of-line loader, and the heartbeat reload uses the same reader.
check('0x57d2200 calls the loader 0x57d25e0 directly', any(x.mnemonic == 'call' and target(x) == 0x57d25e0 for x in insns(0x57d2200)))
check('reload 0x57d37c0 (LatencyJail) calls reader 0x50dce20 directly', any(x.mnemonic == 'call' and target(x) == 0x50dce20 for x in insns(0x57d37c0)))

# Round 6: the 0x57d2200 frame and the not-file default value (GossipConfigInner layout of RE-012-node115-gossip-config-field-types).
gossip = insns(0x57d2200)
at = {x.address: x for x in gossip}
check('0x57d2200 frame is sub rsp, 0x118', at[0x57d220a].op_str == 'rsp, 0x118')
check('rsi = path record (path at +0, create byte at +0x18), rdx = &chain kept in rbp, rcx = caller Location kept in r12',
      [at[a].op_str for a in (0x57d2211, 0x57d2214, 0x57d221d)] == ['r12, rcx', 'rbp, rdx', 'r13d, byte ptr [rsi + 0x18]'])
default = [x.op_str for x in gossip if 0x57d2270 <= x.address < 0x57d22ae]
check('not-file default at rsp+0x30: n_gossip_peers None (+0), root_node_ips cap 0 / ptr 1 (+0x10/+0x18), len and reserved root 0 '
      '(+0x20..+0x30), reserved length 0 (+0x38), try_new_peers 1 (+0x40), split_client_blocks 0 (+0x41), chain = *rbp (+0x42)',
      default == ['eax, byte ptr [rbp]', 'qword ptr [rsp + 0x40], 0', 'qword ptr [rsp + 0x48], 1', 'xmm0, xmm0',
                  'xmmword ptr [rsp + 0x50], xmm0', 'byte ptr [rsp + 0x70], 1', 'byte ptr [rsp + 0x72], al',
                  'qword ptr [rsp + 0x68], 0', 'qword ptr [rsp + 0x30], 0', 'byte ptr [rsp + 0x71], 0'])
check('the writer 0x50df110 gets the default at rsp+0x30; the report gets its fields at rsp+0x30 too (one shared slot)',
      at[0x57d22c1].op_str == 'rdi, [rsp + 0x30]' and target(at[0x57d22d1]) == 0x50df110
      and at[0x57d241c].op_str == 'rdi, [rsp + 0x30]' and target(at[0x57d2424]) == 0x64e0b18)
check('the loader result has its own slot at rsp+0x88 (0x90 bytes, copied whole to the result on Ok)',
      at[0x57d2384].op_str == 'rdi, [rsp + 0x88]' and at[0x57d2397].op_str == 'dword ptr [rsp + 0x88], 2'
      and at[0x57d249e].op_str == 'rsi, [rsp + 0x88]' and at[0x57d24a6].op_str == 'edx, 0x90')
check('the unwind path drops the default through 0x57e2bd0 at rsp+0x30',
      at[0x57d25a1].op_str == 'rdi, [rsp + 0x30]' and target(at[0x57d25a6]) == 0x57e2bd0)

# Round 7: the EvmRpcConfig instance 0x16e5710, its reader 0x1740070 and its reload 0x16e5ba0.
for start, end in [(0x16e5710, 0x16e5b93), (0x1740070, 0x17403c9), (0x16e5ba0, 0x16e5e20)]:
    check(f'FDE {start:#x}..{end:#x} ({end - start} B)', image.ends.get(start) == end)
check('0x16e5710 has one direct caller, 0x175cf4b (in 0x175ceb0)', callers(0x16e5710) == [0x175cf4b])
pre = {x.address: x for x in md.disasm(image.at(0x175cf31, 0x1f), 0x175cf31)}
check('0x175cf31 stores create = 0 at spec+0x18 (spec at rsp+0x140 = rsi)', pre[0x175cf31].op_str == 'byte ptr [rsp + 0x158], 0')
check('0x175cf39 passes Location 0x640f7d0 in rdx', pre[0x175cf39].op_str.startswith('rdx') and target(pre[0x175cf39]) == 0x640f7d0)
check('Location 0x640f7d0 = evm_rpc/src/expensive_call_limiter.rs:46:98', location(0x640f7d0) == 'evm_rpc/src/expensive_call_limiter.rs:46:98')
evm = insns(0x16e5710)
at = {x.address: x for x in evm}
ops = [x.mnemonic + ' ' + x.op_str for x in evm]
check('0x16e5710 frame is sub rsp, 0x98; rdx (Location) kept in rbp', at[0x16e571a].op_str == 'rsp, 0x98' and at[0x16e5721].op_str == 'rbp, rdx')
default = [x.op_str for x in evm if 0x16e5779 <= x.address < 0x16e57a9]
check('not-file default at rsp+0x20 in declaration order: 16, 0.15, 16, 5.0',
      default == ['qword ptr [rsp + 0x20], 0x10', 'rax, 0x3fc3333333333333', 'qword ptr [rsp + 0x28], rax',
                  'qword ptr [rsp + 0x30], 0x10', 'rax, 0x4014000000000000', 'qword ptr [rsp + 0x38], rax'])
check('0x4536e0 holds {5.0, 5.0}: get_logs_time_limit and the interval stored together at +0x30 on the error route',
      image.at(0x4536e0, 16) == struct.pack('<dd', 5.0, 5.0) and at[0x16e59cd].op_str == 'xmm0, xmmword ptr [rip - 0x12922f4]'
      and at[0x16e59d4].op_str == 'xmmword ptr [rbx + 0x30], xmm0')
direct = sorted({target(x) for x in evm if x.mnemonic == 'call' and '[' not in x.op_str})
check('direct calls: writer 0x1740650, reader 0x1740070 and _Unwind_Resume only (the loader is inlined)',
      direct == [0x1740070, 0x1740650, 0x63f0a50])
got = {target(x): image.slots.get(target(x)) for x in evm if x.mnemonic == 'call' and 'rip' in x.op_str}
check('GOT calls: is_file 0x1500d20, modified_time 0x15027d0, report 0x150b310, unwrap_failed 0x1680c30, Once::call 0x5c87d50',
      {got.get(0x64e0950), got.get(0x64e0a10), got.get(0x64e0b18), got.get(0x64df6a0), got.get(0x64df9f0)}
      == {0x1500d20, 0x15027d0, 0x150b310, 0x1680c30, 0x5c87d50})
check('report Location 0x640b478 = base/src/file_mod_time_tracker.rs:119:17 with template 0x43dc01',
      target(at[0x16e5974]) == 0x640b478 and location(0x640b478) == 'base/src/file_mod_time_tracker.rs:119:17'
      and target(at[0x16e5942]) == 0x43dc01)
check('epoch stamp 0xf6401a on the two fallback routes', sum('0xf6401a' in o for o in ops) == 2)
check('the reload 0x16e5ba0 calls the same reader 0x1740070 (at 0x16e5c67)', callers(0x1740070) == [0x16e58a0, 0x16e5c67])
visitor = image.at(0x480dfc, 19)
fields = image.at(0x480e73, 117)
check('0x480dfc is "struct EvmRpcConfig"; 0x480e73 lists max_concurrent_expensive_calls, expensive_call_time_limit, '
      'max_concurrent_get_logs_calls, get_logs_time_limit, evm_rpc_config',
      visitor == b'struct EvmRpcConfig' and fields == b'max_concurrent_expensive_callsexpensive_call_time_limit'
      b'max_concurrent_get_logs_callsget_logs_time_limitevm_rpc_config')

print('failures:', len(failures))
sys.exit(1 if failures else 0)
