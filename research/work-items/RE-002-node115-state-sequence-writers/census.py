"""Serializers of the sequences and records of the saved state in node #115.

census.py                        recheck the stored records against the captured node
census.py --scan OUT MODE UNITS  compare the objects of `build.sh OUT MODE UNITS` with every uncompared function, write OUT.pkl
census.py --select PKL...        choose the records from scan results
census.py --register             write the registry shard
"""
import json
from pathlib import Path
import pickle
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-node115-harness-rematch-01/rematch"))
import packet  # noqa: E402
import match  # noqa: E402
import target as T  # noqa: E402

WINDOW_PREFIX = "node115-state-sequence-writers-"
SHARD = "research/byte-windows/state-sequence-writers.json"
# start: (component, what it writes); the component is that of the registered sibling writers with the same caller
OWNERS = {
    0x2200060: ("abci", "map quote token to status, sequence of (token, enabled or disabled)"),
    0x220F5B0: ("fees", "map of referrers, sequence of (user, ReferrerState)"),
    0x22194C0: ("orderbook", "price levels, sequence of (price, Level)"),
    0x221A5C0: ("abci", "map of users to ordered sets, sequence of (user, set)"),
    0x2221430: ("abci", "SpotClearinghouse user_states, sequence of (user, spot UserState)"),
    0x22229B0: ("orderbook", "open order tracker, sequence of (perp, PerpData)"),
    0x222F090: ("l1-shared", "map sequence without a direct caller"),
    0x2235EB0: ("orderbook", "price levels, sequence of (price, Level)"),
    0x2248B10: ("vaults", "SubAccountTracker, sequence of (user, [SubAccount])"),
    0x224F760: ("fees", "fee fractions, sequence of (user, f64)"),
    0x2263180: ("orderbook", "client order ids, buffered sequence of (oid, cloid)"),
    0x2263480: ("abci", "validator votes on L1 actions, sequence of (action, tracker)"),
    0x226A6D0: ("abci", "optional (u64, bool) pair of the exchange record"),
    0x228CBF0: ("orderbook", "(user, book UserState) pair, buffered"),
    0x2291490: ("orderbook", "(user, book UserState) pair, buffered"),
    0x2929B30: ("assets", "Aqav2DayHistory record"),
    0x2929CF0: ("assets", "Aqav2DayHistory record, buffered"),
    0x2D17810: ("risk", "OraclePx record, buffered"),
    0x2D17DE0: ("risk", "OraclePx record"),
    0x38B81C0: ("risk", "OraclePx record, buffered"),
    0x38B8470: ("risk", "OraclePx record"),
    0x38CAC80: ("orderbook", "TWAP heap key, pretty JSON"),
    0x3BFF710: ("abci", "spot UserState, pretty JSON"),
    0x3C47290: ("assets", "Aqav2DayHistory record, buffered"),
    0x412DDE0: ("l1-shared", "votes, buffered sequence of (validator, ())"),
    0x412FCB0: ("abci", "map of quote tokens to the time of enabling, sequence of (token, time)"),
    0x41338D0: ("abci", "map of users to ordered sets, sequence of (user, set)"),
    0x413B390: ("bridge", "finished withdrawals, sequence of (user and nonce, time)"),
    0x413E2A0: ("orderbook", "open order tracker, sequence of (perp, PerpData)"),
    0x413FD30: ("vaults", "SubAccountTracker, sequence of (user, [SubAccount])"),
    0x414E5E0: ("l1-shared", "votes, buffered sequence of ((), key state)"),
    0x4153A80: ("abci", "map quote token to status, sequence of (token, enabled or disabled)"),
    0x417A2C0: ("abci", "SpotClearinghouse user_states, sequence of (user, spot UserState)"),
    0x417ED50: ("abci", "validator votes on L1 actions, sequence of (action, tracker)"),
    0x4182530: ("abci", "map of tokens to USDC prices, sequence of (token, price)"),
    0x4186A30: ("orderbook", "client order ids, buffered sequence of (oid, cloid)"),
    0x4199910: ("abci", "optional (u64, bool) pair of the exchange record"),
    0x41BB690: ("orderbook", "(user, book UserState) pair, buffered"),
    0x41BC230: ("orderbook", "(price, Level) pair, buffered"),
    0x41C4010: ("orderbook", "(user, book UserState) pair, buffered"),
    0x4221260: ("orderbook", "priority rate, pretty JSON"),
    0x4490310: ("risk", "outcome Template record"),
    0x4490790: ("risk", "outcome Template, pretty JSON"),
    0x4641D80: ("orderbook", "map entry with a list of order ids, pretty JSON"),
    0x4642C50: ("orderbook", "map entry with a list of order ids, pretty JSON"),
    0x4D78240: ("abci", "spot UserState, pretty JSON"),
    0x517F270: ("risk", "OraclePx record"),
    0x5274C90: ("orderbook", "price levels, sequence of (price, Level)"),
    0x5278FD0: ("staking", "set of node addresses, sequence"),
    0x5279C20: ("fees", "map of referrers, sequence of (user, ReferrerState)"),
    0x527B340: ("l1-shared", "votes, sequence of (no voter, time)"),
    0x527F770: ("l1-shared", "votes, sequence of (user and amount, value state)"),
    0x528A930: ("abci", "validator votes on L1 actions, sequence of (action, tracker)"),
    0x528BF30: ("abci", "SpotClearinghouse user_states, sequence of (user, spot UserState)"),
    0x5290FD0: ("l1-shared", "votes, sequence of (no voter, ())"),
    0x5291BD0: ("l1-shared", "votes, sequence of ((), value state)"),
    0x5293D60: ("staking", "EpochTracker, sequence of (number, {account})"),
    0x5298980: ("l1-shared", "votes, sequence of ((), key state)"),
    0x529A5D0: ("l1-shared", "votes, sequence of (hash, value state)"),
    0x529B7A0: ("bridge", "votes, sequence of ((), value state)"),
    0x529BDC0: ("l1-shared", "votes, sequence of (global action, value state)"),
    0x529C7B0: ("orderbook", "book user states, sequence of (user, book UserState)"),
    0x52A7FC0: ("exchange", "AgentTracker pending removals, sequence of (account, {(agent, time)})"),
    0x52B2D80: ("abci", "map of tokens to USDC prices, sequence of (token, price)"),
    0x52B9960: ("orderbook", "price levels, sequence of (price, Level)"),
    0x52BA3E0: ("orderbook", "client order ids, sequence of (cloid, oid)"),
    0x52C0370: ("orderbook", "book user states, sequence of (user, book UserState)"),
    0x52C1050: ("l1-shared", "map sequence without a direct caller"),
    0x52C45B0: ("fees", "fee fractions, sequence of (user, f64)"),
    0x52C7300: ("abci", "withdrawal queue, sequence of (time, [Withdrawal])"),
    0x52CCBF0: ("l1-shared", "votes, sequence of (no voter, signature)"),
    0x52D36A0: ("orderbook", "client order ids, sequence of (oid, cloid)"),
    0x52D8470: ("orderbook", "client order ids, sequence of (user, tracker)"),
    0x52DAC60: ("orderbook", "open order tracker, sequence of (perp, PerpData)"),
    0x52DEA10: ("orderbook", "client order ids, buffered sequence of (oid, cloid)"),
    0x52E3EF0: ("l1-shared", "votes, sequence of (hash, value state)"),
    0x5305CA0: ("bridge", "(time, event id) element of a sequence of unknown length"),
    0x53067A0: ("bridge", "(time, event id) element of a sequence of unknown length"),
    0x547BE00: ("risk", "outcome Template record"),
    0x547C280: ("risk", "outcome Template, pretty JSON"),
    0x5916630: ("orderbook", "book UserState through the byte-sequence probe"),
    0x5917180: ("orderbook", "book UserState through the byte-sequence probe"),
    0x5A2B830: ("assets", "Aqav2DayHistory record"),
    0x5A2B9F0: ("assets", "Aqav2DayHistory record, buffered"),
}


def scan(out, mode, units):
    prior = [w for w in T.registry()[0] if not w["id"].startswith(WINDOW_PREFIX)]
    build, votes = match.Build(sorted((Path(out) / "objects").glob("*.o"))), {}
    hits, _ = build.run(T.free(prior), votes, [])
    row = dict(harness=HERE.name + "/" + mode, units=units, functions=build.emitted, distinct=len(build.funcs))
    Path(str(out).rstrip("/") + ".pkl").write_bytes(pickle.dumps(dict(row=row, hits=hits, votes=votes)))
    print(json.dumps(row))
    for a in sorted(hits):
        h = hits[a][0]
        print(hex(a), "bytes", len(h["body"]), "literal", h["literal"], "score", h["score"], h["names"][0])


def select(argv):
    """packet.select keeps only the functions whose owner it knows, so the owners above are put in its place."""
    packet.owner = lambda symbol, *rest: ("foundation", "vendored-crates")
    packet.private = lambda refs: False
    doc = packet.select(HERE, argv, WINDOW_PREFIX, set(T.FDE) - set(OWNERS))
    for r in doc["records"]:
        r["component"], what = OWNERS[r["start"]]
        r["dependency"] = None
        r["label"] = "%s (0x%x)" % (what, r["start"])
    doc["skipped"] = {}
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")


def main(argv):
    if argv[:1] == ["--scan"]:
        return scan(*argv[1:])
    if argv[:1] == ["--select"]:
        select(argv[1:])
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(packet.verify(HERE, doc)))
    for r in doc["records"]:
        print(hex(r["start"]), r["end"] - r["start"], r["raw_equal_bytes"], r["component"], r["label"])
    if "--register" in argv:
        packet.register(HERE, WINDOW_PREFIX, SHARD)


if __name__ == "__main__":
    main(sys.argv[1:])
