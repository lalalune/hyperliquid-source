#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: checks inventory.tsv, the answers of hl-node to every /info type and /evm method.

The first six columns are what the test every_request_type_and_method_answers_as_the_inventory_says
measures. This script checks the others: the names and their order against the tables of node #115 in
RE-012-i11361-pair23-B-api-dispatch, whether #115 can refuse the type, and that each cited packet
exists. It prints the totals. With --measured FILE it writes the table from the rows in FILE.
"""
import collections
import csv
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
PACKETS = HERE.parent
HEAD = ["route", "request", "no_state", "state", "other_user", "other_dex_or_block", "node115_can_refuse", "evidence"]
ANSWERS = {"answer", "null", "refused", "missing", "-"}

# The packet that compares the reply, or the refusal, with #115.
I = "RE-012-i11361-"
EVIDENCE = {
    "webData2": "RE-015-i3921-web-data-state-115", "webData3": "RE-015-i3921-cum-ledger-writers-115",
    "fileSnapshot": I + "l4-snapshot-replies", "meta": I + "deployed-dex-meta",
    "clearinghouseState": I + "deployed-dex-meta", "openOrders": I + "dex-refusals",
    "frontendOpenOrders": I + "dex-refusals", "activeAssetData": I + "active-asset-data",
    "exchangeStatus": "RE-012-info-exchange-status-115", "vaultSummaries": I + "vault-summaries",
    "userVaultEquities": I + "user-vault-equities", "leadingVaults": I + "leading-vaults",
    "extraAgents": "RE-012-info-extra-agents-fold-115", "subAccounts": I + "sub-accounts",
    "subAccounts2": I + "sub-accounts2", "userFees": I + "user-fees-state",
    "userRateLimit": I + "action-usage-charge", "delegations": I + "delegations",
    "userToMultiSigSigners": I + "user-to-multi-sig-signers", "userRole": I + "user-table-role",
    "perpDexLimits": I + "deployed-dex-replies", "perpDexs": I + "deployed-dex-replies",
    "marginTable": I + "deployed-dex-meta", "allPerpMetas": I + "deployed-dex-meta",
    "perpDexStatus": I + "deployed-dex-meta",
    "perpsAtOpenInterestCap": I + "capped-perps",
    **{name: I + "oi-cap-and-auction-replies" for name in (
        "gossipPriorityAuctionStatus", "aqav2InterestHistory")},
    **{name: I + "outcome-and-star-replies" for name in (
        "outcomeDeployerLimits", "settledOutcome", "settledQuestion", "userStarState")},
    **{name: I + "live-vote-and-halt-replies" for name in ("validatorL1Votes", "outcomeTemplates")},
    "outcomeMeta": I + "outcome-meta-live",
    **{name: I + "votes-auctions-and-outcome-meta" for name in (
        "votes", "perpDeployAuctionStatus", "spotPairDeployAuctionStatus", "spotDeployState")},
    **{name: I + "core-info-replies" for name in (
        "maxMarketOrderNtls", "spotMeta", "spotClearinghouseState", "delegatorSummary", "maxBuilderFee",
        "approvedBuilders")},
    **{name: I + "refused-writer-replies" for name in (
        "userDexAbstraction", "userAbstraction", "perpAnnotation", "perpCategories",
        "perpConciseAnnotations", "tokenAnnotation", "tokenConciseAnnotations")},
    **{name: I + "empty-reserve-replies" for name in (
        "borrowLendUserState", "borrowLendReserveState", "allBorrowLendReserveStates")},
    **{name: I + "block-reads" for name in (
        "eth_getBlockReceipts", "eth_getSystemTxsByBlockHash",
        "eth_getSystemTxsByBlockNumber", "eth_getTransactionReceipt")},
    "eth_call": I + "simulated-transaction",
    **{name: I + "evm-simulation-params" for name in (
        "eth_estimateGas", "eth_feeHistory", "eth_getLogs", "eth_sendRawTransaction")},
    **{name: I + "evm-state-replies" for name in (
        "eth_chainId", "eth_gasPrice", "eth_bigBlockGasPrice", "eth_maxPriorityFeePerGas", "eth_syncing",
        "eth_getBalance", "eth_getCode", "eth_getStorageAt", "eth_getTransactionCount", "eth_usingBigBlocks",
        "net_version", "web3_clientVersion")},
    "eth_getBlockByHash": "RE-011-i3922-block-hash-missing",
    "eth_getBlockByNumber": "RE-011-i3922-block-number-missing",
    "eth_blockNumber": I + "evm-head",
    **{name: I + "evm-core-and-tx-replies" for name in (
        "eth_getBlockTransactionCountByHash", "eth_getBlockTransactionCountByNumber",
        "eth_getTransactionByBlockHashAndIndex", "eth_getTransactionByBlockNumberAndIndex",
        "eth_getTransactionByHash")},
}


def rows(path):
    with open(path, newline="") as file:
        return list(csv.DictReader(file, delimiter="\t"))


def main():
    info = rows(PACKETS / (I + "pair23-B-api-dispatch/info.tsv"))
    evm = rows(PACKETS / (I + "pair23-B-api-dispatch/evm.tsv"))
    order = [("info", row["request"]) for row in info] + [("evm", row["method"]) for row in evm]
    refusal = {row["request"]: "yes" if row["failure_branch"] != "-" else "no" for row in info}
    if "--measured" in sys.argv:
        lines = pathlib.Path(sys.argv[sys.argv.index("--measured") + 1]).read_text().split("\n")
        table = {tuple(line.split("\t")[:2]): line.split("\t") for line in lines if line.count("\t") == 5}
        out = ["\t".join(HEAD)]
        for key in order:
            out.append("\t".join([*table[key], refusal.get(key[1], "-"), EVIDENCE.get(key[1], "-")]))
        (HERE / "inventory.tsv").write_text("\n".join(out) + "\n")
    found = rows(HERE / "inventory.tsv")
    if list(found[0]) != HEAD or [(row["route"], row["request"]) for row in found] != order or len(order) != 84:
        raise SystemExit("the names or their order differ from the tables of #115")
    for row in found:
        name = row["request"]
        if row["node115_can_refuse"] != refusal.get(name, "-") or row["evidence"] != EVIDENCE.get(name, "-"):
            raise SystemExit(f"{name}: evidence columns")
        if row["evidence"] != "-" and not (PACKETS / row["evidence"] / "README.md").is_file():
            raise SystemExit(f"{name}: no packet {row['evidence']}")
        if row["route"] == "info":
            if not {row[column] for column in HEAD[2:6]} <= ANSWERS:
                raise SystemExit(f"{name}: answer")
            if "refused" in [row[column] for column in HEAD[2:6]] and refusal[name] == "no":
                raise SystemExit(f"{name}: refused, but #115 has no failure branch")
    for route, count in ("info", 55), ("evm", 29):
        part = [row for row in found if row["route"] == route]
        print(f"{route}: {len(part)} rows, expected {count}")
        for column in HEAD[2:6]:
            totals = collections.Counter(row[column] for row in part)
            print(f"  {column}:", ", ".join(f"{key} {totals[key]}" for key in sorted(totals)))
    missing = [row["request"] for row in found if row["state"] == "missing"]
    print(f"no answer with state, {len(missing)}:", ", ".join(missing))
    open_ = [row["request"] for row in found if row["state"] != "missing" and row["evidence"] == "-"]
    print(f"answered without a packet in this table, {len(open_)}:", ", ".join(open_))


if __name__ == "__main__":
    main()
