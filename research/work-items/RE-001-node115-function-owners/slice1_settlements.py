#!/usr/bin/env python3
"""Slice 1 (#11362) binary-grounded settlement of unsettled serde types and dependency/sysroot vs first-party conflicts.

  python3 slice1_settlements.py            generate slice1-*.tsv and slice1-settlements.log
  python3 slice1_settlements.py --check    recompute against #115 ELF + pinned registry commit and verify exact match

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only: reads artifacts/node/115/hl-node as data and never executes it.
"""
import argparse
import collections
import csv
import re
import sys
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import decode  # noqa: E402
import owners  # noqa: E402
from features import Features  # noqa: E402

DEFAULT_COMMIT = "164fdce5c1c50000a070fc70fd031997570ce0ba"
DERIVE_RE = re.compile(
    rb"(?:tuple struct|unit struct|newtype struct|struct variant|tuple variant|newtype variant|unit variant|struct|enum) "
)

# Explicit binary-grounded settlements for all 79 unsettled types in type-owners.tsv
# (47 split, 7 payload-part, 6 pattern, 11 layer, 3 none, 5 ambiguous) plus 3 stale reviewed types
# whose live #115 windows moved unanimously. Each entry is checked against #115 binary features below.
# Format: type -> (settled_owner, settled_basis, check_kind, check_arg, note)
SETTLEMENTS = {
    # --- 3 none (vendored crate types with exact matched symbols in live registry) ---
    "Helper": ("crate:alloy_eip7702", "dependency", "label_substr", "alloy_eip7702", "0x22f57e0 alloy_eip7702::auth_list::SignedAuthorization::Helper"),
    "LogFlattenDeserializer": ("crate:alloy_primitives", "dependency", "label_substr", "alloy_primitives", "0x29b0550/0x50d9500 alloy_primitives 1.7.3 log::serde"),
    "LogUnflattenDeserializer": ("crate:alloy_primitives", "dependency", "label_substr", "alloy_primitives", "0x1867c70/0x29b05d0/0x50d9580 alloy_primitives 1.7.3 log::serde"),

    # --- 5 ambiguous ---
    "Point": ("component:l1-shared", "holder-chain", "decoders_held_by", "Range", "8/8 decoders held exclusively by Range -> Hyperliquidity (l1/src/hyperliquidity.rs)"),
    "Range": ("component:l1-shared", "holder-chain", "decoders_held_by", "Hyperliquidity", "8/8 decoders held exclusively by Hyperliquidity (l1/src/hyperliquidity.rs)"),
    "UserStateSerde": ("component:orderbook", "vtable-holder", "vtable_held_by", "Book", "3/3 expecting functions across all 10 vtables held exclusively by Book (l1/src/book/book/mod.rs)"),
    "UserStates": ("component:risk", "holder-chain", "decoders_held_by", "Clearinghouse", "8/8 decoders held exclusively by Clearinghouse (l1/src/clearinghouse/clearinghouse.rs)"),
    "UserState": ("", "ambiguous-split-by-arity", "userstate_arity", "", "2 distinct structs: 4-element decoders (8) held by Vault (vaults); 2-element decoders (8) held by BolePool (l1/src/bole/user_state.rs, l1-shared); 15 expecting thunks: 13 unique by vtable holder, 2 ICF-merged (0x3c4d170, 0x56167f0)"),

    # --- 6 pattern ---
    "ClaimRewardsAction": ("component:action-wire", "payload-vtable", "vtable_action_payload", "", "3/3 expecting vtables (0x6433eb0, 0x647af40, 0x649d000) trace via ContentDeserializer directly to DelayedAction+MultiSigPayload"),
    "TestnetReassessFeesAction": ("component:action-wire", "payload-vtable", "vtable_action_payload", "", "3/3 expecting vtables (0x6428728, 0x646fef8, 0x64acb30) trace via ContentDeserializer directly to DelayedAction+MultiSigPayload"),
    "OrderTypeWire": ("component:orderbook", "holder-chain", "decoders_held_by", "OrderWireSerde", "5/5 decoders held exclusively by OrderWireSerde (l1/order_wire.rs, orderbook in components.json)"),
    "SetGossipPriority": ("component:action-wire", "reviewed-live", "live_unanimous", "action-wire", "4/4 non-dep live windows action-wire; VoteGlobalAction variant reached via UniqueKeyState"),
    "SetUsdcEvmContract": ("component:action-wire", "reviewed-live", "live_unanimous", "action-wire", "8/8 non-dep live windows action-wire; VoteGlobalAction variant reached via UniqueKeyState"),
    "SetUsdcRouting": ("component:action-wire", "reviewed-live", "live_unanimous", "action-wire", "3/3 non-foundation non-dep live windows action-wire; VoteGlobalAction variant reached via UniqueKeyState"),

    # --- 7 payload-part ---
    "CValidatorAction": ("component:action-wire", "reviewed-live", "live_unanimous", "action-wire", "12/12 non-dep live windows action-wire; held by VoteGlobalAction+DelayedAction+MultiSigPayload"),
    "VoteEthDepositAction": ("component:action-wire", "reviewed-live", "live_unanimous", "action-wire", "3/3 non-dep live windows action-wire; held by DelayedAction+L1ValidatorVoteBridgeDepositAction+MultiSigPayload"),
    "FinalizeEvmContractInput": ("component:action-wire", "payload-holder", "decoders_held_by", "FinalizeEvmContractAction", "5/5 decoders held exclusively by FinalizeEvmContractAction (payload)"),
    "Hip3StarOperation": ("component:action-wire", "payload-holder", "decoders_held_by", "Hip3DeployAction", "10/10 decoders held exclusively by Hip3DeployAction (payload)"),
    "Hip3StarProxyOperation": ("component:action-wire", "payload-holder", "decoders_held_by", "Hip3StarOperation", "10/10 decoders held exclusively by Hip3StarOperation -> Hip3DeployAction (payload)"),
    "LiquidateRequest": ("component:action-wire", "payload-holder", "decoders_held_by", "LiquidateAction", "10/10 decoders held exclusively by LiquidateAction (payload)"),
    "UnvalidatedReferenceOracleConfigChange": ("component:action-wire", "payload-holder", "decoders_held_by", "VoteGlobalAction", "decoders held exclusively by VoteGlobalAction (l1/src/action/vote_global.rs)"),

    # --- 11 layer ---
    "BuildBlockContext": ("component:evm", "holder-chain", "decoders_held_by", "HyperEvm", "8/8 decoders held exclusively by HyperEvm (l1/src/evm/hyper_evm.rs); l1 cannot hold node types"),
    "Mempool": ("component:evm", "holder-chain", "decoders_held_by", "BuildBlockContext", "8/8 decoders held exclusively by BuildBlockContext -> HyperEvm (l1/src/evm/hyper_evm.rs)"),
    "MakeQuorumState": ("component:abci", "holder-chain", "decoders_held_by", "HashSignatureTracker", "decoders held exclusively by HashSignatureTracker (l1/src/abci/hash_signature_tracker.rs)"),
    "PriorityDequeEntry": ("component:orderbook", "holder-chain", "decoders_held_by", "Level", "decoders held exclusively by Level (l1/src/book/level.rs)"),
    "PriorityKey": ("component:orderbook", "holder-chain", "decoders_held_by", "Level,PriorityDequeEntry", "decoders held exclusively by Level and PriorityDequeEntry (l1/src/book/level.rs)"),
    "PriorityTracker": ("component:exchange", "holder-chain", "decoders_held_by", "Exchange", "decoders held exclusively by Exchange (l1/src/exchange/exchange.rs)"),
    "GossipPriorityParams": ("component:exchange", "holder-chain", "decoders_held_by", "PriorityTracker", "decoders held exclusively by PriorityTracker -> Exchange"),
    "PriorityRateDelayParams": ("component:exchange", "holder-chain", "decoders_held_by", "PriorityTracker", "decoders held exclusively by PriorityTracker -> Exchange"),
    "ValidatorL1StreamTracker": ("component:exchange", "holder-chain", "decoders_held_by", "Exchange", "decoders held exclusively by Exchange (l1/src/exchange/exchange.rs)"),
    "ValidatorHardPolicy": ("component:l1-shared", "holder-chain", "decoders_held_by", "RawSignatureTracker,ValidatorL1VoteTracker", "decoders held by RawSignatureTracker (l1/src/raw_signature_tracker.rs) and ValidatorL1VoteTracker"),
    "ErrDurGuard": ("component:foundation", "holder-chain", "decoders_held_by", "Exchange,Oracle,MidToSpotOracleEmaTracker,ReferenceOracle", "shared base guard decoded across Exchange and Oracle in l1; 5/5 non-dep decoders foundation"),

    # --- 47 split ---
    "BugAlertAck": ("component:node-runtime", "reviewed-live", "live_unanimous", "node-runtime", "non-foundation live windows unanimous node-runtime"),
    "DeployerState": ("component:exchange", "reviewed-live", "live_unanimous", "exchange", "non-foundation live windows unanimous exchange; held by OutcomeTracker"),
    "Hip3BackstopLiquidatorParams": ("component:dex-registry", "reviewed-live", "live_unanimous", "dex-registry", "11/11 non-dep live windows dex-registry"),
    "HotfixArgs": ("component:node-runtime", "reviewed-live", "live_unanimous", "node-runtime", "4/4 live windows node-runtime; held by HotfixMetadata"),
    "HotfixMetadata": ("component:node-runtime", "reviewed-live", "live_unanimous", "node-runtime", "4/4 live windows node-runtime; held by IndexedArtifactSerde"),
    "Ignore": ("component:node-runtime", "reviewed-live", "live_unanimous", "node-runtime", "non-foundation live windows unanimous node-runtime"),
    "IndexedArtifactSerde": ("component:node-runtime", "reviewed-live", "live_unanimous", "node-runtime", "3/3 non-dep live windows node-runtime; caller holds node/src/artifact.rs"),
    "NodeArtifact": ("component:node-runtime", "reviewed-live", "live_unanimous", "node-runtime", "3/3 non-dep live windows node-runtime; held by IndexedArtifactSerde"),
    "PerpData": ("component:orderbook", "reviewed-live", "live_unanimous", "orderbook", "11/11 live windows orderbook"),
    "PublisherBinaryMetadata": ("component:node-runtime", "reviewed-live", "live_unanimous", "node-runtime", "4/4 live windows node-runtime; held by IndexedArtifactSerde"),
    "Reserve": ("component:exchange", "reviewed-live", "live_unanimous", "exchange", "8/8 live windows exchange; held by Reserves"),
    "Reserves": ("component:exchange", "reviewed-live", "live_unanimous", "exchange", "11/11 live windows exchange; held by BolePool"),
    "RetiredSigner": ("component:staking", "reviewed-live", "live_unanimous", "staking", "non-foundation live windows unanimous staking; held by CStaking"),
    "SignedIndexedUpload": ("component:node-runtime", "reviewed-live", "live_unanimous", "node-runtime", "5/5 live windows node-runtime; caller holds node/src/artifact.rs"),
    "ValidatorL1VoteAction": ("component:action-wire", "reviewed-live", "live_unanimous", "action-wire", "38/38 non-foundation non-dep live windows action-wire"),
    "VisorMetadata": ("component:node-runtime", "reviewed-live", "live_unanimous", "node-runtime", "4/4 live windows node-runtime; held by IndexedArtifactSerde"),
    "VoteGlobalVaultModification": ("component:action-wire", "reviewed-live", "live_unanimous", "action-wire", "7/7 non-dep live windows action-wire"),

    "ActionDelayer": ("component:action-wire", "component-pattern", "component_pattern", "l1/action_delayer.rs", "research/components.json assigns l1/action_delayer.rs explicitly to action-wire"),
    "ActionTracker": ("component:staking", "holder-chain", "decoders_held_by", "ValidatorL1VoteTracker", "decoders held exclusively by ValidatorL1VoteTracker (staking); 7/7 non-dep decoders staking"),
    "CloidTracker": ("component:orderbook", "holder-chain", "decoders_held_by", "Book", "decoders held exclusively by Book (l1/src/book/book/mod.rs)"),
    "UserCloidTracker": ("component:orderbook", "holder-chain", "decoders_held_by", "CloidTracker", "decoders held exclusively by CloidTracker -> Book (l1/src/book/book/mod.rs)"),
    "DelayedActionId": ("component:action-wire", "holder-chain", "decoders_held_by", "DelayedAction", "decoders held exclusively by DelayedAction (action-wire)"),
    "FundingTracker": ("component:risk", "holder-chain", "decoders_held_by", "PerpDex", "expecting 3/3 risk + 5/8 decoders risk; PerpDex clearinghouse funding state"),
    "GasAuction": ("component:exchange", "holder-chain", "decoders_held_by", "Exchange,GossipPriorityGasAuction", "decoders held exclusively by Exchange and GossipPriorityGasAuction -> PriorityTracker -> Exchange"),
    "GossipPriorityGasAuction": ("component:exchange", "holder-chain", "decoders_held_by", "PriorityTracker", "decoders held exclusively by PriorityTracker -> Exchange"),
    "Hardfork": ("component:l1-shared", "holder-chain", "decoders_held_by", "Context", "decoders held exclusively by Context (l1-shared)"),
    "HashHardQuorum": ("component:abci", "holder-chain", "decoders_held_by", "HashSignatureTracker", "decoders held exclusively by HashSignatureTracker (l1/src/abci/hash_signature_tracker.rs)"),
    "LtHash": ("component:evm", "holder-chain", "decoders_held_by", "LtHashes", "decoders held exclusively by LtHashes -> l1/src/evm/evm_db.rs; 3/3 decoders evm"),
    "LtHashes": ("component:evm", "holder-chain", "loc_holder", "l1/src/evm/evm_db.rs", "decoders called by l1/src/evm/evm_db.rs; 3/3 decoders evm; storage_moves.py moved savep<LtHashes> to evm"),
    "MedianStreamTracker": ("component:foundation", "holder-chain", "decoders_held_by", "ValidatorL1StreamTracker,ReferenceOracle", "shared stream utility across ValidatorL1StreamTracker (exchange) and ReferenceOracle (risk); 3/3 expecting + 12/15 non-dep decoders foundation"),
    "MidToSpotOracleEmaTracker": ("component:risk", "holder-chain", "decoders_held_by", "Oracle", "decoders held exclusively by Oracle (l1/src/clearinghouse/oracle/oracle.rs)"),
    "MultiSigVecData": ("component:action-wire", "holder-chain", "direct_caller_comp", "action-wire", "decoders called exclusively by action-wire MultiSigAction compact wire decoder"),
    "NewPriorityRateDelayParams": ("component:action-wire", "holder-chain", "direct_caller_comp", "action-wire", "13/13 decoders action-wire; called by VoteGlobalAction (l1/src/action/vote_global.rs)"),
    "OracleUpdates": ("component:exchange", "holder-chain", "decoders_held_by", "ExchangeMisc", "decoders held exclusively by ExchangeMisc (exchange)"),
    "PendingWithdrawals": ("component:staking", "holder-chain", "decoders_held_by", "CStaking", "decoders held exclusively by CStaking (staking); 6/6 non-dep decoders staking"),
    "PerpCoin": ("component:assets", "expecting-and-scope", "expecting_comp", "assets", "3/3 expecting windows assets (l1/src/asset/ newtype over coin string, wrapped by Unvalidated<PerpCoin> in actions)"),
    "ReferenceOracleConfig": ("component:risk", "holder-chain", "decoders_held_by", "ReferenceOracleConfigs", "decoders held exclusively by ReferenceOracleConfigs -> ReferenceOracle (l1/src/clearinghouse/oracle/reference_oracle.rs)"),
    "ReferenceOracleConfigChange": ("component:risk", "holder-chain", "decoders_held_by", "ReferenceOracleConfigs", "decoders held exclusively by ReferenceOracleConfigs -> ReferenceOracle"),
    "ReferenceOracleConfigs": ("component:risk", "holder-chain", "decoders_held_by", "ReferenceOracle", "decoders held exclusively by ReferenceOracle (l1/src/clearinghouse/oracle/reference_oracle.rs)"),
    "ReferenceOracleKey": ("component:risk", "holder-chain", "decoders_held_by", "Oracle,ReferenceOracle,ReferenceOracleConfigs", "decoders held exclusively by Oracle/ReferenceOracle/ReferenceOracleConfigs (risk)"),
    "ReserveLegState": ("component:exchange", "holder-chain", "decoders_held_by", "Reserve", "decoders held exclusively by Reserve -> Reserves -> BolePool (exchange)"),
    "SetSubDeployerInput": ("component:action-wire", "holder-chain", "direct_caller_comp", "action-wire", "5/5 non-dep decoders action-wire; called exclusively from Action payload decoders"),
    "TwapHeapKey": ("component:orderbook", "holder-chain", "decoders_held_by", "TwapTracker", "decoders held exclusively by TwapTracker (orderbook)"),
    "UnvalidatedOutcomeNameAndDescription": ("component:action-wire", "holder-chain", "decoders_held_by", "RegisterTemplateArgs,RegisterTokensAndOutcomeArgs,RegisterTokensAndQuestionArgs,SettleOutcomeArgs,SettleQuestionArgs,UnvalidatedCollection", "decoders held exclusively by OutcomeDeployAction argument structs and UnvalidatedCollection (action-wire)"),
    "UnvalidatedTemplateInstance": ("component:action-wire", "holder-chain", "decoders_held_by", "OutcomeDeployAction,OutcomeDeployOperation,UniqueKeyState,ValidatorL1VoteTracker", "decoders held exclusively by OutcomeDeployAction/OutcomeDeployOperation (action-wire) and UniqueKeyState/ValidatorL1VoteTracker"),
    "UnvalidatedTemplateRole": ("component:action-wire", "holder-chain", "decoders_held_by", "RegisterTemplateArgs", "decoders held exclusively by RegisterTemplateArgs (action-wire)"),
    "ValueState": ("component:foundation", "holder-chain", "decoders_held_by", "UniqueKeyState", "decoders held exclusively by UniqueKeyState (foundation); 3/3 expecting windows foundation"),

    # --- 3 newly split types in type-rulings.tsv ---
    "GrowthMode": ("component:assets", "type-ruling", "expecting_comp", "dex-registry", "type-rulings.tsv: writers stand in the same runs as MarginMode (assets); expecting windows registered under dex-registry (holder Hip3DeployerFee)"),
    "Share": ("component:exchange", "type-ruling", "expecting_comp", "vaults", "type-rulings.tsv: held by ReserveLegState (exchange) and lending UserState; expecting windows registered under vaults"),
    "UniqueKeyState": ("component:l1-shared", "type-ruling", "expecting_comp", "foundation", "type-rulings.tsv: held solely by RawSignatureTracker (l1/src/raw_signature_tracker.rs); expecting/decoder windows under foundation"),

    # --- 3 stale reviewed types in e78dd1f76b type-owners.tsv updated on live HEAD ---
    "EvmContract": ("component:assets", "reviewed-live", "live_unanimous", "assets", "11/11 live windows assets (SpotMeta evm_extra_wei_decimals field)"),
    "UserData": ("component:orderbook", "reviewed-live", "live_unanimous", "orderbook", "3/3 live windows orderbook (OpenOrderTracker value type)"),
    "GossipPriorityGasAuctionChange": ("component:action-wire", "reviewed-live", "live_unanimous", "action-wire", "9/9 non-dep live windows action-wire (SetGossipPriority variant payload)"),
}


def nearest_type_holders(x, t):
    found = set()
    for a in x.by:
        if t not in x.types[a] or x.size[a] <= 64:
            continue
        seen, front = {a}, {a}
        for _ in range(5):
            nxt = set()
            for f in front:
                for c in x.callers.get(f, ()):
                    if c in seen:
                        continue
                    seen.add(c)
                    nt = x.types[c] - {t}
                    if nt:
                        found.update(nt)
                    else:
                        nxt.add(c)
            front = nxt
            if not front:
                break
    return found


def vtable_holders(x, a, exclude_type=None):
    found = set()
    for vp in x.method_slots.get(a, ()):
        refs = [f[0] for f in x.functions if any(to == vp for _, _, to in f[5])]
        seen, front = set(refs), list(refs)
        for _ in range(6):
            nxt = []
            hit = set()
            for f in front:
                for c in x.callers.get(f, ()):
                    if c in seen:
                        continue
                    seen.add(c)
                    nt = x.types[c] - ({exclude_type} if exclude_type else set())
                    if nt:
                        hit.update(nt)
                    else:
                        nxt.append(c)
            if hit:
                found.update(hit)
                break
            front = nxt
            if not front:
                break
    return found


def find_derive_load(x, md, start, size, typ):
    """Find an instruction in [start, start+size) whose RIP-relative load reaches a derive string of `typ`."""
    code = x.image.read(".text", start, size)
    ro_base, ro_off, ro_len, _ = x.image.sections[".rodata"]
    rel_base, _, rel_len, _ = x.image.sections[".data.rel.ro"]
    ro = x.image.data[ro_off:ro_off + ro_len]
    pat = re.compile(DERIVE_RE.pattern + re.escape(typ.encode()) + rb"(?:::\w+)?(?:\b| with )")
    for ins in md.disasm(code, start):
        m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
        if not m:
            continue
        target = ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
        if ro_base <= target < ro_base + ro_len:
            pts, via = [target], "rodata"
        elif rel_base <= target < rel_base + rel_len:
            pts, via = [
                x.image.relative[s]
                for s in range(target, min(target + 0x40, rel_base + rel_len), 8)
                if s in x.image.relative
            ], "data.rel.ro"
        else:
            continue
        for p in pts:
            if ro_base <= p < ro_base + ro_len:
                chunk = ro[p - ro_base:p - ro_base + 140]
                if pat.match(chunk):
                    text = chunk.split(b"\0", 1)[0][:100].decode("ascii", "ignore")
                    m2 = re.match(
                        r"((?:tuple struct|unit struct|newtype struct|struct variant|tuple variant|newtype variant|unit variant|struct|enum) [A-Za-z0-9_:]+(?: with \d+ elements?)?)",
                        text,
                    )
                    return ins.address, via, target, p, m2.group(1) if m2 else text[:60]
    return None


def verify_settlement(x, rules, t, spec):
    owner, basis, check_kind, arg, _ = spec
    fns = sorted(a for a, named in x.types.items() if t in named)
    if not (fns):
        raise AssertionError(f"{t}: no functions name type in #115")
    exp_c, dec_c, dep_c = collections.Counter(), collections.Counter(), collections.Counter()
    for a in fns:
        w = rules.window.get(a)
        if not w:
            continue
        if w.get("dependency"):
            dep_c[w["dependency"]] += 1
        elif x.size[a] <= 64:
            exp_c[w["component"]] += 1
        else:
            dec_c[w["component"]] += 1

    if check_kind == "label_substr":
        if not (any(a in rules.window and arg in rules.window[a]["label"] for a in fns)):
            raise AssertionError(f"{t}: {arg} not in window labels")
    elif check_kind == "decoders_held_by":
        want = set(arg.split(","))
        got = nearest_type_holders(x, t)
        if not (got and got <= want):
            raise AssertionError(f"{t}: holders {got} not subset of {want}")
    elif check_kind == "vtable_held_by":
        want = set(arg.split(","))
        for a in fns:
            got = vtable_holders(x, a, t)
            if not (got and got <= want):
                raise AssertionError(f"{t} {a:#x}: vtable holders {got} not subset of {want}")
    elif check_kind == "vtable_action_payload":
        for a in fns:
            got = vtable_holders(x, a, t)
            if not (got == {"DelayedAction", "MultiSigPayload"}):
                raise AssertionError(f"{t} {a:#x}: vtable holders {got} != ACTION")
    elif check_kind == "userstate_arity":
        d4 = [a for a in fns if any("with 4 elements" in s for s in x.texts[a])]
        d2 = [a for a in fns if any("with 2 elements" in s for s in x.texts[a])]
        if not (len(d4) == 8 and len(d2) == 8):
            raise AssertionError(f"UserState arity counts {len(d4)}, {len(d2)}")
        for a, expect in [(d4, {"Vault"}), (d2, {"BolePool"})]:
            for fn in a:
                got = set()
                seen, front = {fn}, {fn}
                for _ in range(5):
                    nxt = set()
                    for f in front:
                        for c in x.callers.get(f, ()):
                            if c in seen:
                                continue
                            seen.add(c)
                            nt = x.types[c] - {"UserState"}
                            if nt:
                                got.update(nt)
                            else:
                                nxt.add(c)
                    front = nxt
                    if not front:
                        break
                if not (got == expect):
                    raise AssertionError(f"UserState {fn:#x} holders={got} != {expect}")
    elif check_kind == "live_unanimous":
        rest = (set(exp_c) | set(dec_c)) - {"foundation"}
        if not (rest == {arg}):
            raise AssertionError(f"{t}: live non-foundation components {rest} != {{{arg}}}")
    elif check_kind == "component_pattern":
        if not (owners.path_owner(arg, x.components) == owner.split(":", 1)[1]):
            raise AssertionError(f"{t}: components.json mismatch for {arg}")
    elif check_kind == "loc_holder":
        found_loc = False
        for a in fns:
            if x.size[a] <= 64:
                continue
            seen, front = {a}, {a}
            for _ in range(4):
                nxt = set()
                for f in front:
                    for c in x.callers.get(f, ()):
                        if c in seen:
                            continue
                        seen.add(c)
                        if any(p[0] == arg for p in x.locations[c]):
                            found_loc = True
                        elif not x.types[c]:
                            nxt.add(c)
                front = nxt
                if not front:
                    break
        if not (found_loc):
            raise AssertionError(f"{t}: no caller with Location {arg}")
    elif check_kind == "direct_caller_comp":
        comps = set()
        for a in fns:
            if x.size[a] <= 64:
                continue
            for c in x.callers.get(a, ()):
                cw = rules.window.get(c)
                if cw and not cw.get("dependency"):
                    comps.add(cw["component"])
        if not (arg in comps):
            raise AssertionError(f"{t}: expected direct caller in {arg}, got {comps}")
    elif check_kind == "expecting_comp":
        if not (set(exp_c) == {arg}):
            raise AssertionError(f"{t}: expecting components {exp_c} != {{{arg}}}")
    else:
        raise AssertionError(f"Unknown check_kind {check_kind}")

    live_str = (
        "exp={" + ",".join(f"{k}:{v}" for k, v in sorted(exp_c.items())) + "} "
        "dec={" + ",".join(f"{k}:{v}" for k, v in sorted(dec_c.items())) + "} "
        "dep={" + ",".join(f"{k}:{v}" for k, v in sorted(dep_c.items())) + "}"
    )
    return len(fns), sum(x.size[a] for a in fns), live_str


def build(commit):
    x = Features(decode.Image(), decode.load())
    reg = owners.Registry(commit)
    with (PACKET / "type-owners.tsv").open() as fh:
        old_types = {r["type"]: r for r in csv.DictReader(fh, delimiter="\t")}
    rules = owners.Rules(x, reg, old_types)

    unsettled_old = {
        t for t, r in old_types.items()
        if r["basis"] in ("split", "payload-part", "pattern", "layer", "none", "ambiguous")
    }
    missing = unsettled_old - set(SETTLEMENTS)
    if not (not missing):
        raise AssertionError(f"Unsettled types missing from SETTLEMENTS: {sorted(missing)}")

    type_rows = []
    settled_map = {t: dict(r) for t, r in old_types.items()}
    for t in sorted(SETTLEMENTS):
        spec = SETTLEMENTS[t]
        n_fns, n_bytes, live_str = verify_settlement(x, rules, t, spec)
        old = old_types[t]
        type_rows.append((
            t, old["basis"], old["owner"], spec[0], spec[1],
            n_fns, n_bytes, live_str, spec[4],
        ))
        settled_map[t] = {"type": t, "owner": spec[0], "basis": spec[1]}

    def settled_type_of(a):
        for t in sorted(x.types[a]):
            if t == "UserState":
                if any("with 4 elements" in s for s in x.texts[a]):
                    return "component:vaults", "UserState[4] (holder-chain:Vault)"
                if any("with 2 elements" in s for s in x.texts[a]):
                    return "component:l1-shared", "UserState[2] (holder-chain:BolePool/bole/user_state.rs)"
                return None
            row = settled_map[t]
            b = row["basis"]
            if row["owner"] and b not in ("split", "pattern", "layer", "payload-part", "ambiguous", "ambiguous-split-by-arity", "none"):
                return row["owner"], f"{t} ({b})"
        return None

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    dep_rows = []
    drop_rows = []
    other_rows = []
    vts_by_drop = collections.defaultdict(list)
    for vp, drop, sz, al, ms in x.vtables:
        if drop is not None:
            vts_by_drop[drop].append((vp, sz, al, len(ms)))

    for a, w in sorted(rules.window.items()):
        tag = w.get("dependency") or ""
        mine = "component:" + w["component"]
        sz = x.size[a]
        st = settled_type_of(a)
        ol = rules.own_location(a)
        ds = rules.drop_slot(a)

        if tag:
            if st and st[0].startswith("component:"):
                typ_raw = st[1].split(" ")[0].split("[")[0]
                hit = find_derive_load(x, md, a, sz, typ_raw)
                load_va = f"{hit[0]:#x}" if hit else ""
                via = hit[1] if hit else "call-graph-only"
                dstr = hit[4] if hit else ""
                old_basis = old_types[typ_raw]["basis"]
                status = "ready-proved" if old_basis in ("file", "path", "reviewed", "payload", "holder") else "ready-after-type-settlement"
                dep_rows.append((
                    f"{a:#x}", f"{a + sz:#x}", sz, w["id"], w["component"], tag,
                    st[1], st[0], status, load_va, via, dstr,
                ))
            elif ol and ol[0].startswith("component:"):
                dep_rows.append((
                    f"{a:#x}", f"{a + sz:#x}", sz, w["id"], w["component"], tag,
                    f"own-location:{ol[1]}", ol[0], "ready-own-location", "", "location", ol[1],
                ))
            continue

        if st and st[0] != mine:
            other_rows.append((
                f"{a:#x}", f"{a + sz:#x}", sz, w["id"], w["component"],
                st[0], "own-type-settled", st[1], w["label"][:100].replace("\t", " "),
            ))
            continue
        if ol and ol[0] != mine:
            other_rows.append((
                f"{a:#x}", f"{a + sz:#x}", sz, w["id"], w["component"],
                ol[0], "own-location", ol[1], w["label"][:100].replace("\t", " "),
            ))
            continue

        if ds and not st and not ol:
            vlist = vts_by_drop.get(a, [])
            if not (vlist):
                raise AssertionError(f"drop_slot {a:#x} missing vtable")
            vstr = ",".join(f"{vp:#x}" for vp, _, _, _ in vlist[:6])
            drop_rows.append((
                f"{a:#x}", f"{a + sz:#x}", sz, w["id"], w["component"],
                len(vlist), vstr, "rust-core", w["label"][:100].replace("\t", " "),
            ))

    files = {
        "slice1-type-settlements.tsv": owners.tsv(
            ("type", "old_basis", "old_owner", "settled_owner", "settled_basis", "functions", "bytes", "live_windows", "binary_evidence"),
            type_rows,
        ),
        "slice1-dep-conflicts.tsv": owners.tsv(
            ("start_va", "end_va", "size", "window_id", "current_component", "current_dependency", "type_evidence", "settled_owner", "status", "derive_load_va", "derive_via", "derive_text"),
            dep_rows,
        ),
        "slice1-drop-glue.tsv": owners.tsv(
            ("start_va", "end_va", "size", "window_id", "current_component", "vtable_count", "vtable_vas", "proposed_dependency", "label"),
            drop_rows,
        ),
        "slice1-other-component.tsv": owners.tsv(
            ("start_va", "end_va", "size", "window_id", "current_component", "settled_owner", "rule", "evidence", "label"),
            other_rows,
        ),
    }

    log_lines = [
        f"target_sha256: {decode.SHA}",
        f"registry_commit: {commit}",
        f"type_settlements: {len(type_rows)} (all {len(unsettled_old)} unsettled types + {len(type_rows) - len(unsettled_old)} settled/reviewed audits)",
        f"type_settlement_bases: {dict(sorted(collections.Counter(r[4] for r in type_rows).items()))}",
        f"dep_conflicts_total: {len(dep_rows)} ({sum(r[2] for r in dep_rows)} B)",
        f"dep_conflicts_with_direct_derive_load: {sum(1 for r in dep_rows if r[9])}",
        f"dep_conflicts_by_status: {dict(sorted(collections.Counter(r[8] for r in dep_rows).items()))}",
        f"dep_conflicts_by_owner_top10: {collections.Counter(r[7] for r in dep_rows).most_common(10)}",
        f"drop_glue_as_component: {len(drop_rows)} ({sum(r[2] for r in drop_rows)} B)",
        f"drop_glue_by_component: {dict(sorted(collections.Counter(r[4] for r in drop_rows).items()))}",
        f"other_component_after_type_settlement: {len(other_rows)} ({sum(r[2] for r in other_rows)} B)",
    ]
    for r in other_rows[:30]:
        log_lines.append(f"  other_component: {r[0]} ({r[2]} B) {r[3]} {r[4]} -> {r[5]} [{r[6]}: {r[7]}]")
    if len(other_rows) > 30:
        log_lines.append(f"  ... ({len(other_rows) - 30} more rows in slice1-other-component.tsv)")

    neg_ok = []
    for bad_t, bad_spec in (
        ("Point", ("component:evm", "holder-chain", "decoders_held_by", "HyperEvm", "bogus")),
        ("TestnetReassessFeesAction", ("component:fees", "vtable-holder", "vtable_held_by", "FeeTracker", "bogus")),
        ("UserStateSerde", ("component:risk", "vtable-holder", "vtable_held_by", "Clearinghouse", "bogus")),
    ):
        try:
            verify_settlement(x, rules, bad_t, bad_spec)
        except AssertionError:
            neg_ok.append(bad_t)
        else:
            raise AssertionError(f"Negative control {bad_t} failed to reject bogus claim")
    log_lines.append(f"negative_controls_rejected: {len(neg_ok)}/3 ({', '.join(neg_ok)})")
    files["slice1-settlements.log"] = "\n".join(log_lines) + "\n"
    return files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--commit", default=DEFAULT_COMMIT)
    args = ap.parse_args()
    files = build(args.commit)
    for name, text in files.items():
        p = PACKET / name
        if args.check:
            if not p.exists() or p.read_text() != text:
                raise SystemExit(f"{name}: rebuilt file differs")
        else:
            p.write_text(text)
    print(files["slice1-settlements.log"], end="")


if __name__ == "__main__":
    main()
