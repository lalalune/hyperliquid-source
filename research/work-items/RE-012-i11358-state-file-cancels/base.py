"""The populated state file with one market, one spot pair and accounts that can trade."""
import mp

A, B, C = "0x" + "91" * 20, "0x" + "23" * 20, "0x" + "57" * 20
T0 = "2024-01-02T03:04:05.678"
MS0 = 1704164645678
M = lambda **k: mp.Map(k.items())


def half():
    return M(levels=[])


def book(asset):
    return mp.Map([("halfs", [half(), half()]), ("oid_to_key", []), ("cloid_tracker", M(user_trackers=[])),
                   ("bod", M(e=[], l=0, n=0)), ("asset", asset), ("user_states", []), ("last_trade_px", 1), ("total_sz", 0)])


def token(name, sz, wei, spots):
    return mp.Map([("deployer", None), ("spec", M(name=name, szDecimals=sz, weiDecimals=wei)), ("spots", spots)])


def state(raw):
    t = mp.load(raw)
    e = t["exchange"]
    l = e["locus"]
    cls = l["cls"][0]
    cls.put("meta", mp.Map([("universe", [M(szDecimals=2, name="ABC", marginTableId=50, marginMode="normal"), M(szDecimals=2, name="XYZ", marginTableId=50, marginMode="normal")]), ("pdi", 0),
        ("marginTableIdToMarginTable", [[50, mp.Map([("description", "flat"), ("margin_tiers", [M(lower_bound=0, max_leverage=50, maintenance_deduction=0)]), ("collateral_token", 0)])]]),
        ("collateralToken", 0), ("collateralTokenName", "USDC")]))
    us = cls["user_states"]
    us.put("user_to_state", [[u, M(u=10**12)] for u in (A, B)])
    for k in ("users_with_positions", "asset_to_oi_szi", "ar"):
        us.put(k, [])
    us.put("open_order_tracker", M(user_to_data=[]))
    px = lambda p: M(u=T0, p=p, d=p)
    cls["oracle"].put("pxs2", [[px(p), px(p), px(p)] for p in (50000, 70000)])
    for k in ("halted_assets", "override_max_signed_distances_from_oracle", "isolated_external", "isolated_oracle"):
        cls.put(k, [])
    main = cls["moh"]["Main"]
    main.put("asset_to_recent_oi", [])
    main.put("override_max_oi_per_second", [])
    main.put("assets_at_open_interest_cap", [])
    scl = l["scl"]
    meta = scl["meta"]
    old = meta["token_infos"][0]
    for k in ("utd", "tto", "otq", "ots", "qts"):
        meta["outr"].put(k, [])
    infos = []
    for name, sz, wei, spots in (("USDC", 8, 8, [0]), ("SPT", 2, 8, [0])):
        row = mp.Map(old)
        row.put("spec", M(name=name, szDecimals=sz, weiDecimals=wei))
        row.put("spots", spots)
        row.put("frozen_users", [])
        infos.append(row)
    meta.put("token_infos", infos)
    meta.put("spot_infos", [mp.Map([("tokens", [1, 0]), ("deploy_time", T0)])])
    meta.put("quote_token_to_status", [[0, "Enabled"]])
    scl.put("user_states", [[u, M(b=[[0, M(t=10**12)], [1, M(t=10**12)]])] for u in (A, B)] + scl["user_states"])
    scl.put("token_to_max_supply", [[0, 2**63], [1, 2 * 10**15]])
    dex = e["perp_dexs"][0]
    dex.put("books", [book(0), book(1)])
    e.put("spot_books", [book(0)])
    e["spot_books"][0].put("last_trade_px", 50000)
    e["hyperliquidity"].put("spot_to_range", [[0, None]])
    e.put("post_only_until_time", "1970-01-01T00:00:00")
    e.put("post_only_until_height", 0)
    e.put("spot_disabled", False)
    ctx = l["ctx"]
    ctx.put("prev_time", "2024-01-02T03:04:05.578")
    ctx.put("next_oid", 100)
    ust = l["ust"]
    ust.extend([[u, M()] for u in (A, B)])
    return t


def diff(a, b, path="", out=print):
    if type(a) == type(b) == mp.Map and [k for k, _ in a] == [k for k, _ in b]:
        for k, v in a:
            diff(v, b[k], path + "/" + str(k), out)
    elif type(a) == type(b) == list and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            diff(x, y, path + "/" + str(i), out)
    elif mp.dump(a) != mp.dump(b):
        out(path, repr(a)[:1500], "=>", repr(b)[:1500])
