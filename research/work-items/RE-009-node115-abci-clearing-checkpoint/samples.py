"""Synthetic visitor inputs. Only the interpreted #115 writers supply expected output."""
import struct

CLOCK = "2024-01-02T03:04:05.678"
EPOCH = "1970-01-01T00:00:00"
MAX = (1 << 64) - 1
NAMES = (
    "meta user_states oracle total_net_deposit total_non_bridge_deposit "
    "perform_auto_deleveraging adl_shortfall_remaining bridge2_withdraw_fee "
    "daily_exchange_scaled_and_raw_vlms halted_assets override_max_signed_distances_from_oracle "
    "max_withdraw_leverage last_set_global_time lnsgt usdc_ntl_scale isolated_external "
    "isolated_oracle moh znfn"
).split()


def user(i):
    return bytes([i]) * 20


def pack(obj):
    """Small input vocabulary. In particular integer widths need not be minimal."""
    if obj is None:
        return b"\xc0"
    if isinstance(obj, bool):
        return b"\xc3" if obj else b"\xc2"
    if isinstance(obj, int):
        if -32 <= obj < 128:
            return bytes([obj & 255])
        return b"\xd3" + struct.pack(">q", obj) if obj < 0 else b"\xcf" + struct.pack(">Q", obj)
    if isinstance(obj, float):
        return b"\xcb" + struct.pack(">d", obj)
    if isinstance(obj, bytes):
        return b"\xc4" + bytes([len(obj)]) + obj
    if isinstance(obj, str):
        data = obj.encode()
        return (bytes([0xa0 + len(data)]) if len(data) < 32 else b"\xd9" + bytes([len(data)])) + data
    if isinstance(obj, list):
        prefix = bytes([0x90 + len(obj)]) if len(obj) < 16 else b"\xdc" + struct.pack(">H", len(obj))
        return prefix + b"".join(map(pack, obj))
    if isinstance(obj, dict):
        prefix = bytes([0x80 + len(obj)]) if len(obj) < 16 else b"\xde" + struct.pack(">H", len(obj))
        return prefix + b"".join(pack(k) + pack(v) for k, v in obj.items())
    raise ValueError(obj)


def empty_row():
    meta = [[], 0, [], 2, "USD"]
    users = [[], [], False, [], [[]], []]
    oracle = [[], [0, None, None], [[], [], [["e", 3]]]]
    main = {"Main": [[], [], [1, 2], []]}
    return dict(zip(NAMES, [
        meta, users, oracle, 3, 4, False, 5, 6, [], [], [], 7, CLOCK, EPOCH,
        [8.5, 0], [], [], main, 0,
    ], strict=True))


def populated():
    row = empty_row()
    row["meta"] = [
        [[3, "ABC", 260, "strictIsolated"], [1, "XYZ", 1, "noCross"], [0, "VV", 2]],
        0,
        [[260, ["tiered", [[0, 10, 11], [15, 3, 8]], 9]], [1, ["flat", [[0, 5, 0]], 0]]],
        1, "Test",
    ]
    daily = [["2024-02-29", [36, 78]], ["2023-10-29", [0, 100]]]
    positions = [
        [12, {"s": -15, "l": {"C": 17}, "M": 25, "f": {"a": -1, "o": -2, "c": 3}, "e": 10}],
        [3, {"l": {"I": {"l": 12, "u": -50}}}],
    ]
    entry = {"u": -15, "p": {"p": positions, "n": 4}, "D": daily, "l": CLOCK, "S": [20, 17], "r": 12}
    orders = {"a": [[12, {"n": [2, 4], "s": [1, 8], "P": -4, "p": 32, "l": 2}]], "e": 501}
    row["user_states"] = [
        [[user(2), entry], [user(1), {}]], [user(2), user(1)], True, [[6, -99], [5, 11]],
        [[[user(2), orders]]], [user(3)],
    ]
    pxs = [[[CLOCK, 2, 3], [EPOCH, 99, 100], [CLOCK, 11, 12]]]
    special = {"s": "usdtUsdcPx"}
    mark = {"p": [4, "Mark"]}
    prices = [[[user(2), [CLOCK, 8]]], 6, [5, 10]]
    config = [["a", 2, 0.6, True, True], [[mark, ["d", 5, 0.25, True, False]]]]
    reference = [[[special, prices]], [[user(9), CLOCK]], config, [[special, [0, None, None]]]]
    ema = [1.0, 2.0, 3.0, CLOCK, 42]
    row["oracle"] = {
        "pxs2": pxs, "err_dur_guard": [5.0, CLOCK, EPOCH], "ror": reference,
        "lmpe": [[5, ema]], "msoe": [[[2, ema]], [0, None, CLOCK]], "psro": [[5, 4]],
        "pmpo": [[4, 2]], "pmep": [[9, 8]], "mpcg": [[mark, [0, EPOCH, None]]],
    }
    row.update(
        total_net_deposit=-40000, total_non_bridge_deposit=MAX, perform_auto_deleveraging=True,
        daily_exchange_scaled_and_raw_vlms=daily, halted_assets=[5, 3, 10],
        override_max_signed_distances_from_oracle=[[3, 0.0], [1, -0.75]],
        isolated_external=[[5, 1.25]], isolated_oracle=[[8, -2.5]],
        usdc_ntl_scale=[1.25, 8], znfn=9,
        moh={"Main": [[[8, -9], [6, 10]], [[11, 7]], [10, 23], [90, 24]]},
    )
    return row


def hip3():
    return [[1, 2, 3, 4, 5, 6], ["abc", "abc def", user(5), None, None], [CLOCK]]


def alternate():
    row = empty_row()
    row["meta"][1] = 1
    row["usdc_ntl_scale"] = [-0.0, MAX]
    h = hip3()
    permissions = [[{"hip3Star": "order"}, [user(3)]], ["setOracle", [user(2), user(1)]]]
    h[1][3:] = [user(1), user(2), [[2, 3], [1, 4]], permissions]
    h[2] = [CLOCK, EPOCH, 7, "m", True]
    h.extend([
        [[[user(2), 50], [user(1), 34]]],
        [[[user(3), None], [user(2), [False, True]], [user(1), [True, False]]], [[7, 8], [3, 12]]],
        [[2, [[1.1, "blocked"], None]], [1, [[0.5, "disabled"], EPOCH]], [7, [[0.25, "enabled"], CLOCK]]],
    ])
    row["moh"] = {"Hip3": h}
    return row


def others():
    yield "empty", []
    other = empty_row()
    other["meta"][1] = 1
    other["moh"] = {"Hip3": hip3()}
    yield "two-rows", [empty_row(), other]

    # Repeat the fixed price array, use different keys for each of the
    # adjacent maps and reverse two user maps before named encoding.
    row = empty_row()
    h = hip3()
    h[2] = [CLOCK, CLOCK, 3, "Na", False]
    row["moh"] = {"Hip3": h}
    row["meta"] = [[[3, "Φ", 100, "normal"]], 5, [[5, ["", [[8, 9, 12], [17, 15, 1]], 2]]], 6, "α"]
    key = {"p": [3, "Spot"]}
    native = {"s": "nativePx"}
    other = {"p": [0, "ExternalPerp"]}
    prices = [
        [[CLOCK, 7, 8], [EPOCH, 11, 12], [CLOCK, 13, 14]],
        [[CLOCK, 15, 16], [CLOCK, 17, 18], [CLOCK, 19, 20]],
    ]
    latest = [[user(3), [CLOCK, 7]], [user(2), [EPOCH, 13]]]
    config = [
        ["a", 8, 2.25, True, False],
        [[other, ["e", 9, 0.25, False, True]], [native, ["a", None, None, False, False]]],
    ]
    reference = [
        [[key, [latest, None, [1, 2]]], [other, [[], 21, [2, 3]]]],
        [[user(2), EPOCH], [user(1), CLOCK]], config, [[key, [7.5, EPOCH, None]]],
    ]
    row["oracle"] = [
        prices, [0.5, None, CLOCK], reference, [[[1, [3, 4, 5, None, 7]]], [0, None, None]],
        [[9, [1, 2, 3, None, 4]]], [[3, 0]], [[5, 7]], [[6, 9]], [[other, [1.5, None, EPOCH]]],
    ]
    yield "mixed-oracle", [empty_row(), row]

    row = empty_row()
    members = [
        [1, {"f": {"o": 1}, "l": {"C": 20}, "M": 20}],
        [2, {}],
        [3, {"l": {"I": {"l": 20, "u": 0}}, "e": 0}],
    ]
    state = {"u": 0, "l": EPOCH, "D": [["2024-02-29", [0, 0]]], "p": {"p": members, "n": 0},
             "S": [0, 0], "r": 0}
    row["user_states"][0] = [[user(2), state], [user(3), {"p": {"n": 33}}]]
    assets = [[7, {"p": 13, "l": 2}], [5, {"p": 4, "l": 1, "n": [0, 0], "s": [0, 0], "P": 0}]]
    row["user_states"][4] = [[[user(4), {}], [user(2), {"a": assets}]]]
    yield "sparse-positions", [row]

    row = empty_row()
    ordinary = (
        "registerAsset setOracle insertMarginTable setFeeRecipient haltTrading setMarginTableIds "
        "setOpenInterestCaps setFundingMultipliers setMarginModes setDeployerFees setFundingInterestRates "
        "disableDex setPerpAnnotation migrateDexQuoteToken setFundingClamps"
    ).split()
    star = "modifyApproval modifyBackstopLiquidatorApproval setReduceOnly cancel cancelAll order sendAsset setOracle"
    actions = ordinary + [{"hip3Star": x} for x in star.split()]
    h = hip3()
    h[1] += [[], [[x, []] for x in reversed(actions)]]
    h[2] += [CLOCK, 3, "UserDisabled", False]
    h += [[[]], [[], []], []]
    row["moh"] = {"Hip3": h}
    yield "actions", [row]

    row = empty_row()
    h = hip3()
    h[2] += [CLOCK, 0, "ValidatorDisabled", False]
    h += [[[]], [[[user(3), [False, False]]], []], []]
    row["moh"] = {"Hip3": h}
    yield "approval", [row]

    row = empty_row()
    keys = [{"p": [4, "ExternalPerp"]}, {"p": [2, "Spot"]}, {"s": "nativePx"},
            {"s": "usdtUsdcPx"}, {"p": [4, "Mark"]}, {"p": [4, "Spot"]}]
    row["oracle"][2] = [[[keys[0], [[], None, [3, 12]]]], [],
                        [["d", 0, 0, False, True], [[key, {}] for key in keys]]]
    yield "reference-order", [row]

    row = empty_row()
    row["meta"][2] = [[1, ["all", [[9, 2, 4], [0, 3, 5], [0, 4, 11]], 0]]]
    row["halted_assets"] = [1, 5, 1]
    yield "duplicates", [row]

    row = empty_row()
    row["max_withdraw_leverage"] = 255
    row["total_net_deposit"] = -(1 << 63)
    row["meta"] = [[[255, "X", 2**32 - 1]], 1, [[2**32 - 1, ["", [[0, 255, MAX]], 1]]], 0, "A"]
    row["user_states"][0] = [[user(2), {"p": {"p": [[1, {"l": {"C": 2**32 - 1}}]]}}]]
    row["moh"]["Main"][0] = [[i, v] for i, v in enumerate(
        [-2**63, -2**31-1, -2**31, -32769, -32768, -129, -128, -33, -32, -1, 0, 127, 128, 256, 65536, 2**63-1])]
    row["daily_exchange_scaled_and_raw_vlms"] = [["+10000-10-10", [7, 0]], ["-0001-01-02", [0, 0]]]
    row["isolated_external"] = [[3, float("inf")], [9, float("-inf")]]
    row["usdc_ntl_scale"] = [struct.unpack(">d", bytes.fromhex("7ff8000011223344"))[0], 4]
    yield "boundaries", [row]


def mutations():
    """Edits to writer output, with expected behavior of the actual reader/writers."""
    h = bytes.fromhex
    p, a = "populated", "alternate"

    def field(label, key, old, new, expected="refuse", fixture=p):
        return label, fixture, pack(key) + pack(old), pack(key) + pack(new), expected

    prefix = h("91de0013") + pack("meta")
    yield "vector-width", p, prefix, h("dc0001") + prefix[1:], "rewrite"
    yield "row-width", p, prefix, h("91df00000013") + pack("meta"), "rewrite"
    yield "missing-meta", p, prefix, h("91de0013") + pack("Meta"), "refuse"
    yield "missing-tail", p, pack("znfn") + h("09"), b"", "refuse"
    yield "invalid-clock", p, pack("last_set_global_time") + pack(CLOCK), pack("last_set_global_time") + pack("bad"), "refuse"
    yield "malformed-utf8", p, pack("tiered"), h("a1ff"), "refuse"
    yield "wrong-day", p, pack("2024-02-29") + h("82a161"), pack("2023-02-29") + h("82a161"), "refuse"
    yield "negative-volume", p, pack("2023-10-29") + h("81a17264"), pack("2023-10-29") + h("81a172ff"), "refuse"
    yield "unknown-margin-mode", p, pack("strictIsolated"), pack("isolated"), "refuse"
    yield "margin-id-width", p, pack("marginTableId") + h("cd0104"), pack("marginTableId") + pack(260), "rewrite"
    yield "margin-id-overflow", p, pack("marginTableId") + h("cd0104"), pack("marginTableId") + pack(2**32), "refuse"
    yield field("margin-id-zero", "marginTableId", 1, 0)
    yield field("decimal-overflow", "szDecimals", 3, 256)
    yield field("tier-leverage-zero", "max_leverage", 10, 0)
    yield field("tier-leverage-overflow", "max_leverage", 10, 256)
    yield field("negative-deduction", "maintenance_deduction", 11, -1)
    yield "no-deduction", p, pack("maintenance_deduction") + h("0b"), pack("maintenance_deduction") + h("c0"), "refuse"
    yield field("zero-withdraw", "max_withdraw_leverage", 7, 0)
    yield field("withdraw-overflow", "max_withdraw_leverage", 7, 256)
    yield field("unsigned-negative", "total_non_bridge_deposit", MAX, -1)
    yield field("adl-negative", "adl_shortfall_remaining", 5, -1)
    yield field("fee-negative", "bridge2_withdraw_fee", 6, -1)
    yield field("unsigned-tail-negative", "znfn", 9, -1)
    yield field("flag-integer", "perform_auto_deleveraging", True, 1)
    yield field("signed-overflow", "total_net_deposit", 3, 1 << 63, fixture=a)
    yield field("signed-min", "total_net_deposit", 3, -(1 << 63), "accept", a)
    yield field("scale-missing-token", "usdc_ntl_scale", [1.25, 0], [1.25])
    yield field("scale-negative-token", "usdc_ntl_scale", [1.25, 0], [1.25, -1])
    yield field("scale-normalize-token", "usdc_ntl_scale", [1.25, 0], [1.25, 7], "rewrite")
    yield field("scale-invalid", "usdc_ntl_scale", [1.25, 0], [None, 0])
    yield field("unsorted-set", "halted_assets", [3, 5, 10], [10, 3, 5, 3], "rewrite")
    yield field("duplicate-sorted-map", "asset_to_recent_oi", [[6, 10], [8, -9]], [[6, 10], [6, -9]])
    yield field("main-guard-zero", "bucket_millis", 23, 0)
    yield "main-variant", p, pack("Main"), pack("main"), "refuse"
    yield field("invalid-user-clock", "l", CLOCK, None)
    yield field("negative-user-volume", "r", 12, -1)
    yield field("position-leverage-zero", "C", 17, 0)
    yield "position-leverage-max", p, pack("C") + h("11"), pack("C") + h("ceffffffff"), "accept"
    yield field("position-leverage-overflow", "C", 17, 2**32)
    yield field("isolated-leverage-zero", "l", 12, 0)
    yield "order-leverage-zero", p, h("a17020a16c02"), h("a17020a16c00"), "refuse"
    yield "order-price-zero", p, h("a17020a16c02"), h("a17000a16c02"), "refuse"
    yield "order-side-count", p, h("a16e920204"), h("a16e9102"), "refuse"
    yield "duplicate-user", p, pack("0x" + "01" * 20) + h("80"), pack("0x" + "02" * 20) + h("80"), "refuse"
    yield "user-default", p, pack("0x" + "01" * 20) + h("80"), pack("0x" + "01" * 20) + pack({"u": 0}), "rewrite"
    yield "unknown-source", p, pack("m") + pack("a"), pack("m") + pack("A"), "refuse"
    yield "price-count", p, pack("pxs2") + h("9193"), pack("pxs2") + h("9192"), "refuse"
    yield "ema-field-name", p, pack("lmpe") + h("91920585") + pack("num"), pack("lmpe") + h("91920585") + pack("NUM"), "refuse"
    yield field("reference-median", "m", 6, 0)
    yield field("zero-pmpo", "pmpo", [[4, 2]], [[4, 0]])
    yield field("zero-pmep", "pmep", [[9, 8]], [[9, 0]])
    yield field("zero-psro", "psro", [[5, 4]], [[5, 0]], "accept")
    yield "hip3-variant", a, pack("Hip3"), pack("HIP3"), "refuse"
    yield field("limit-daily-zero", "daily_px_range", 5, 0, fixture=a)
    yield field("invalid-growth", "gm", "blocked", "Blocked", fixture=a)
    yield "unknown-action", a, pack("setOracle"), pack("SetOracle"), "refuse"
    yield "unknown-star", a, pack("order"), pack("orders"), "refuse"
    yield field("unknown-disabled", "disabled_state", "m", "M", fixture=a)
    yield field("validator-disabled", "disabled_state", "m", "ValidatorDisabled", "accept", a)
    yield field("unset-fee-recipient", "fee_recipient", "0x" + "02" * 20, None, "accept", a)
    yield "duplicate-deposit", a, pack("0x" + "01" * 20) + h("22"), pack("0x" + "02" * 20) + h("22"), "refuse"
    yield "set-approval", a, h("81a172c3"), h("82a172c3a162c3"), "accept"
