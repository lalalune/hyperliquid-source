#!/usr/bin/env python3
"""Two replies to `clearinghouseState`, from the meaning of each member.

Exact fractions, and none of the formulas of the target. The liquidation price
is where the equity is the maintenance margin, with other markets at their mark.
"""
import json
from fractions import Fraction

UNIT = 10**6
TIME = 1_700_000_000_123
MAX_WITHDRAW_LEVERAGE = 5
# Lower bound, largest leverage, deduction.
TABLES = {50: [(0, 10, 0)], 51: [(0, 20, 0), (100_000_000, 10, 2_500_000)]}
# Name, size decimals, margin table, mark price.
MARKETS = [('A"B', 2, 50, 10_500), ("XYZ", 0, 51, 2_500_000)]


def text(value):
    digits = f"{float(value):.10f}".rstrip("0")
    digits = "0." if digits == "-0." else digits
    return digits + "0" if digits.endswith(".") else digits


def usd(units):
    return text(Fraction(units, UNIT))


def tier(table, notional):
    return [row for row in TABLES[table] if row[0] <= notional][-1]


class Position:
    def __init__(self, market, size, entry, leverage, raw=None, funding=(0, 0, 0)):
        self.name, self.decimals, self.table, mark = MARKETS[market]
        self.size, self.entry, self.leverage, self.raw, self.funding = size, entry, leverage, raw, funding
        self.value = mark * size
        self.notional = abs(self.value)
        self.isolated = raw is not None

    def margin(self, limit=None):
        if self.isolated:
            return max(0, self.value + self.raw)
        return self.notional // min(self.leverage, limit or self.leverage)

    def maintenance(self):
        _, leverage, deduction = tier(self.table, self.notional)
        return self.notional // (2 * leverage) - deduction

    def liquidation(self, others):
        """`others` is the equity above the maintenance margin without this position."""
        rows = TABLES[self.table]
        for (low, leverage, deduction), high in zip(rows, [row[0] for row in rows[1:]] + [None]):
            # others + price * size = price * |size| / (2 * leverage) - deduction
            price = (others + deduction) / (Fraction(abs(self.size), 2 * leverage) - self.size)
            notional = price * abs(self.size)
            if price > 0 and notional >= low and (high is None or notional <= high):
                return text(price / 10 ** (6 - self.decimals))
        return None

    def json(self, others):
        pnl = self.value - (self.entry if self.size > 0 else -self.entry)
        leverage = {"type": "isolated" if self.isolated else "cross", "value": self.leverage}
        if self.isolated:
            leverage["rawUsd"] = usd(self.raw)
        position = {
            "coin": self.name,
            "szi": text(Fraction(self.size, 10**self.decimals)),
            "leverage": leverage,
            "entryPx": text(Fraction(self.entry // abs(self.size), 10 ** (6 - self.decimals))),
            "positionValue": usd(self.notional),
            "unrealizedPnl": usd(pnl),
            "returnOnEquity": text(Fraction(pnl * self.leverage, self.entry)),
            "liquidationPx": self.liquidation(others),
            "marginUsed": usd(self.margin()),
            "maxLeverage": tier(self.table, self.notional)[1],
            "cumFunding": dict(zip(["allTime", "sinceOpen", "sinceChange"], map(usd, self.funding))),
        }
        return {"type": "oneWay", "position": position}


def summary(cash, positions):
    raw = cash + sum(p.raw for p in positions if p.isolated)
    values = [raw + sum(p.value for p in positions), sum(p.notional for p in positions), raw]
    values.append(sum(p.margin() for p in positions))
    return dict(zip(["accountValue", "totalNtlPos", "totalRawUsd", "totalMarginUsed"], map(usd, values)))


def reply(cash, reserved, positions):
    cross = [p for p in positions if not p.isolated]
    equity = cash + sum(p.value for p in cross)

    def others(position):
        if position.isolated:
            return position.raw
        rest = [p for p in cross if p is not position]
        return cash + sum(p.value - p.maintenance() for p in rest)

    free = equity - sum(p.margin(MAX_WITHDRAW_LEVERAGE) for p in cross)
    return {
        "marginSummary": summary(cash, positions),
        "crossMarginSummary": summary(cash, cross),
        "crossMaintenanceMarginUsed": usd(sum(p.maintenance() for p in cross)),
        "withdrawable": usd(max(0, max(0, free) - reserved)),
        "assetPositions": [p.json(others(p)) for p in positions],
        "time": TIME,
    }


ACCOUNTS = [
    (190_000_000, 3_000_000, [
        Position(0, 1_003, 10_000_000, 7),
        Position(1, -60, 160_000_000, 10, funding=(5_000_001, -2, 0)),
    ]),
    (1_000_000, 250_000, [
        Position(0, -3, 70_000, 3, funding=(0, 0, -1)),
        Position(1, 40, 91_000_007, 3, raw=-60_000_000),
    ]),
]

if __name__ == "__main__":
    for account in ACCOUNTS:
        print(json.dumps(reply(*account), separators=(",", ":")))
