#!/usr/bin/env python3
"""Element types of node #115 `Locus` and `Exchange`, read from their MessagePack-bytes sequence readers.

For each element the reader calls one decoder; this prints the call site, the decoder, and the text the
decoder passes to serde's `Expected` (the type name in `invalid type` errors, e.g. `struct BolePool`).
Element k is the k-th listed call site (inferred from order; the sites are listed below and checked to be
direct calls). Required elements are the indices passed to `invalid_length` in the same reader.
Box offsets and sizes come from RE-008-locus-msc-fields-115 and RE-008-abci-state-fields-115.

python3 fields.py > fields.tsv     (needs capstone and pyelftools)
"""
import importlib.util, re, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
spec = importlib.util.spec_from_file_location('alt_state_census', ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
t = base.Target()
md = Cs(CS_ARCH_X86, CS_MODE_64)
INVALID_LENGTH = 0x2f7fe90

LOCUS = (0x2fc21d0, 'ctx cls scl ftr ust chn pdl uaR blp qus ctr uac vlt hcm pmu msc',
         '8c 1f8 27f 430 56e 6a8 6d4 70b 8d3 9a8 a2c ab2 b88 c29 c60 c9e',
         '0 7c0 80 7d8 968 b9a b98 9f8 670 b78 a78 9b0 a18 b99 b90 a38')
EXCHANGE = (0x2fe66b0, '''locus perp_dexs spot_books agent_tracker funding_distribute_guard funding_update_guard sub_account_tracker
 allowed_liquidators bridge2 staking c_staking funding_err_dur_guard max_order_distance_from_anchor scheduled_freeze_height
 cancel_aggressive_orders_at_open_interest_cap_guard last_hlp_cancel_time post_only_until_time post_only_until_height
 spot_twap_tracker user_to_display_name book_empty_user_states_pruning_guard user_to_scheduled_cancel hyperliquidity
 spot_disabled prune_agent_idx max_hlp_withdraw_fraction_per_day hlp_start_of_day_account_value pvs
 register_token_gas_auction perp_deploy_gas_auction spot_pair_deploy_gas_auction hyper_evm vtg begin_block_logic_guard
 user_to_evm_state multi_sig_tracker reserve_accumulators partial_liquidation_cooldown evm_enabled
 validator_l1_vote_tracker staking_link_tracker action_delayer default_hip3_limits hip3_stale_mark_px_guard
 disabled_precompiles lvt hip3_no_cross initial_usdc_evm_system_balance validator_l1_stream_tracker
 user_to_evm_to_l1_wei_remaining dex_abstraction_enabled hil oh pt pmi pmn lhvt advt msc''',
            '''e7 1d2 26e 2fc 5eb 650 680 88b 921 9eb b4e c17 c9b cdb d19 d58 d97 dda e18 1088 115a 1199 12f1 13c7 13fe
 143c 147c 14ba 14f9 177d 187f 1986 1a7a 1bb1 1bf0 1cf1 1db3 1eb0 1efc 1f33 20e0 217d 22d4 23b0 262e 2746 278e
 27c8 28be 299d 2a50 2a8a 2b9f 2c53 2df5 2eae 2f27 2fe0 30f8''',
            '''0 3ac0 3ad8 3af0 4158 4168 3c58 41e8 ba0 3f08 d88 4200 4220 10e8 4178 4288 4294 4228 3ce8 3f88 4188 3fa8 3fc8
 42ac 4230 4238 10f8 4240 3a00 3a40 3a80 1108 3d40 4198 3ff8 4018 4038 37e0 42ad 4058 40a0 40c0 41a8 41d8 4250
 42a0 42ae 4268 37f0 4138 42af 3830 3d78 3858 42b0 4270 3d98 3e50 3908''')


def rip(i):
    """Address of a `[rip +/- disp]` operand, or None."""
    m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', i.op_str)
    return i.address + i.size + (1 if m[1] == '+' else -1) * int(m[2], 16) if m else None


def dis(a):
    return list(md.disasm(t.read(a, t.fde[a] - a), a))


def target_of(i):
    return int(i.op_str, 16) if i.mnemonic == 'call' and re.fullmatch(r'0x[0-9a-f]+', i.op_str) else None


def text_of_fmt(fn):
    """The string a small `Expected::fmt` writes: `lea rsi, [rip+s]` with its length in edx."""
    L = dis(fn)
    for k, i in enumerate(L):
        if i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip'):
            a = rip(i)
            for j in L[k:k + 4]:
                m = re.fullmatch(r'edx, (0x[0-9a-f]+|\d+)', j.op_str)
                if a and j.mnemonic == 'mov' and m:
                    return t.read(a, int(m[1], 0)).decode()
    return None


def expecting(fn, depth=0):
    """Expected texts reachable from a small decoder: records {0, 0, 1, fmt} in .data.rel.ro point at the fmt function."""
    if fn not in t.fde or t.fde[fn] - fn > 0x400:
        return []
    out = []
    for i in dis(fn):
        if i.mnemonic == 'lea' and rip(i):
            rec = rip(i)
            f = t.rel.get(rec + 24)
            if f in t.fde and t.read(rec, 24) == struct.pack('<QQQ', 0, 0, 1):
                s = text_of_fmt(f)
                if s:
                    out.append(s)
        elif depth < 2 and target_of(i):
            out += expecting(target_of(i), depth + 1)
    return out


def required(reader):
    """Indices loaded into esi and then passed to invalid_length, directly or after one jump: elements without a default."""
    L, out = dis(reader), set()
    at = {i.address: k for k, i in enumerate(L)}

    def reaches(k, hops=1):
        for j in L[k + 1:k + 9]:
            if 'esi' in j.op_str.split(',')[0]:
                return False
            if target_of(j) == INVALID_LENGTH:
                return True
            if j.mnemonic == 'jmp' and re.fullmatch(r'0x[0-9a-f]+', j.op_str):
                return hops > 0 and int(j.op_str, 16) in at and reaches(at[int(j.op_str, 16)] - 1, hops - 1)
            if j.mnemonic in ('call', 'ret') or j.mnemonic.startswith('j'):
                return False
        return False
    for k, i in enumerate(L):
        m = re.fullmatch(r'esi, (0x[0-9a-f]+|\d+)', i.op_str)
        v = 0 if (i.mnemonic == 'xor' and i.op_str == 'esi, esi') else int(m[1], 0) if (i.mnemonic == 'mov' and m) else None
        if v is not None and reaches(k):
            out.add(v)
    return out


def table(spec, kind):
    reader, names, sites, offsets = spec
    names, sites, offsets = names.split(), [int(x, 16) for x in sites.split()], [int(x, 16) for x in offsets.split()]
    assert len(names) == len(sites) == len(offsets) and sites == sorted(sites), kind
    calls = {i.address - reader: target_of(i) for i in dis(reader) if target_of(i)}
    req = required(reader)
    rows = []
    for k, (n, s, o) in enumerate(zip(names, sites, offsets)):
        assert s in calls, (kind, n, hex(s))
        d = calls[s]
        rows.append((kind, k, n, f'{o:#x}', f'{reader + s:#x}', f'{d:#x}', f'{t.fde[d] - d:#x}',
                     'required' if k in req else 'default', '; '.join(dict.fromkeys(expecting(d))) or '-'))
    return rows


if __name__ == '__main__':
    print('\t'.join(('struct', 'index', 'field', 'box_offset', 'call_site', 'decoder', 'decoder_size', 'missing', 'expecting')))
    for spec, kind in ((LOCUS, 'Locus'), (EXCHANGE, 'Exchange')):
        for r in table(spec, kind):
            print('\t'.join(map(str, r)))
