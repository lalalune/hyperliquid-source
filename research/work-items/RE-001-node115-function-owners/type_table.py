#!/usr/bin/env python3
"""Write type-owners.tsv: which component or crate owns each type that a serde string in node #115 names.

basis      meaning
file       the type's name is the stem of a first-party source file that a panic Location names
path       a string in the binary gives the type's module path
reviewed   the registered `expecting` functions of the type (or, marked by hand below, its decoders) carry one component
dependency a public type of a crate, recognised by name and field count
split      reviewers registered functions of the type under different components; the owner is the one of `expecting`
pattern    an action payload: every observed source file of an action type is in l1/src/action/, so action-wire is likely
ambiguous  two types or two source files share the name
none       nothing found
"""
import collections, json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import decode  # noqa: E402
from features import Features  # noqa: E402
from owners import Registry, path_component  # noqa: E402

CRATES = {'AccessList': 'alloy_eip2930', 'AccessListItem': 'alloy_eip2930', 'AccountOverride': 'alloy_rpc_types_eth', 'BlockOverrides': 'alloy_rpc_types_eth',
          'TransactionRequest': 'alloy_rpc_types_eth', 'Header': 'alloy_consensus', 'HumanReadableRepr': 'alloy_primitives', 'LogData': 'alloy_primitives',
          'InvalidRequest': 'jsonrpsee_types', 'Request': 'jsonrpsee_types', 'Withdrawal': 'alloy_eips'}
FILES = dict(x.split('=') for x in '''
AgentTracker=l1/src/agent_tracker.rs ApiSecrets=base/src/api_secrets.rs Book=l1/src/book/book/mod.rs BookOrder=l1/src/book/book_orders.rs
BookOrders=l1/src/book/book_orders.rs Books=l1/src/books.rs Bridge2=l1/src/bridge2.rs BucketGuard=base/src/bucket_guard.rs
Clearinghouse=l1/src/clearinghouse/clearinghouse.rs Clearinghouses=l1/src/dex_registry/clearinghouses.rs EvmDbSerde=l1/src/evm/evm_db.rs
EvmState=l1/src/evm/evm_state.rs Exchange=l1/src/exchange/exchange.rs GossipConfigInner=node/src/gossip_config.rs
HashSignatureTracker=l1/src/abci/hash_signature_tracker.rs HyperEvm=l1/src/evm/hyper_evm.rs Hyperliquidity=l1/src/hyperliquidity.rs
Level=l1/src/book/level.rs MarginTableSerde=l1/src/clearinghouse/margin_table.rs Mempool=node/src/consensus/mempool.rs NonceSetDe=l1/src/nonce_set.rs
Oracle=l1/src/clearinghouse/oracle/oracle.rs OracleKind=l1/src/clearinghouse/oracle/oracle_kind.rs Pdi=l1/src/asset/pdi.rs
PerpDex=l1/src/dex_registry/perp_dex.rs PerpDexs=l1/src/dex_registry/perp_dex.rs PerpMeta=l1/src/perp_meta.rs
Position=l1/src/clearinghouse/position.rs PositionMap=l1/src/clearinghouse/position_map.rs RawSignatureTracker=l1/src/raw_signature_tracker.rs
RawVlm=l1/src/raw_vlm.rs ReferenceOracle=l1/src/clearinghouse/oracle/reference_oracle.rs ScaledVlm=l1/src/scaled_vlm.rs
SignatureTracker=node/src/consensus/signature_tracker.rs Slab=l1/src/slab/slab.rs SpotClearinghouse=l1/src/spot_clearinghouse/spot_clearinghouse.rs
SpotMeta=l1/src/spot_meta.rs Staking=l1/src/staking.rs StaticConfig=global_constants/src/static_config.rs SubAccount=l1/src/sub_account.rs
Time=base/src/time.rs UserOutcomeAction=l1/src/action/user_outcome.rs Vault=l1/src/vault/mod.rs VaultTransferAction=l1/src/action/vault_transfer.rs
VisorTimeLock=node/src/visor_time_lock.rs VoteGlobalAction=l1/src/action/vote_global.rs WithdrawAction3=l1/src/action/withdraw3.rs'''.split())
PATHS = {'NoVoter': 'l1::hard_quorum_policy::NoVoter', 'Round': 'l1::node_types::round::Round', 'Validator': 'node::consensus::validator::Validator'}
# No `expecting` window; every registered first-party decoder that names the type carries this component.
DECODERS = {'DecimalString': 'action-wire', 'NodeInfoRequest': 'info-api', 'OutcomeDeployOperation': 'action-wire', 'SetBole': 'action-wire',
            'JsonRpcResult': 'evm-rpc', 'VaultRelationship': 'vaults'}
PAYLOADS = set('SetGossipPriority SetUsdcEvmContract SetUsdcRouting LiquidateRequest Hip3StarOperation Hip3StarProxyOperation FinalizeEvmContractInput OrderTypeWire'.split())
# `UserState` has 2 or 4 fields, and l1/src has bole/user_state.rs and clearinghouse/user_state.rs.
AMBIGUOUS = {'Range', 'Point', 'UserState', 'UserStates', 'UserStateSerde'}


def main(commit):
    x = Features(decode.Image(), decode.load())
    window = {w['start']: w for w in Registry(commit).windows}
    expecting, decoders = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    for a, named in x.types.items():
        w = window.get(a)
        if w and not w.get('dependency'):
            for t in named:
                (expecting if x.size[a] <= 64 else decoders)[t][w['component']] += 1
    strings = b'\0'.join(x.image.data[o:o + n] for _, o, n, _ in [x.image.sections['.rodata']])
    rows = []
    for t in sorted({t for s in x.types.values() for t in s}):
        votes, others = expecting[t], decoders[t]
        top = votes.most_common(1)[0][0] if votes else ''
        source = FILES.get(t) or PATHS.get(t, '')
        action = re.search(r'Action\d?$', t)
        if t in CRATES:
            owner, basis = 'crate:' + CRATES[t], 'dependency'
        elif t in FILES:
            if source not in x.component:
                raise SystemExit(f'{source}: no Location names this file')
            owner, basis = 'component:' + x.component[source], 'file'
        elif t in PATHS:
            if source.encode() not in strings:
                raise SystemExit(f'{source}: string not found')
            owner, basis = 'component:' + path_component(source, x.components), 'path'
        elif t in AMBIGUOUS:
            owner, basis = '', 'ambiguous'
        elif t in DECODERS:
            owner, basis = 'component:' + DECODERS[t], 'reviewed'
        elif t in PAYLOADS or action and top != 'action-wire':
            owner, basis = 'component:action-wire', 'pattern'
        elif top:
            rest = set(votes) | set(others) - {'foundation'}
            owner, basis = 'component:' + top, 'reviewed' if rest == {top} else 'split'
        else:
            owner, basis = '', 'none'
        show = lambda c: ' '.join(f'{k}:{n}' for k, n in sorted(c.items(), key=lambda kv: (-kv[1], kv[0])))
        rows.append((t, owner, basis, source, show(votes), show(others)))
    (PACKET / 'type-owners.tsv').write_text('type\towner\tbasis\tsource\texpecting_windows\tdecoder_windows\n' + ''.join('\t'.join(r) + '\n' for r in rows))
    print(collections.Counter(r[2] for r in rows))


if __name__ == '__main__':
    main(sys.argv[1])
