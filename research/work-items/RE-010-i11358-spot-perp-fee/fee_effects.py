# SPDX-License-Identifier: MIT
"""Counterfactuals for the five #115 fee-control sites, limited to the recorded fixtures."""

EXPECTED = {0x2BFF858: 9, 0x2BFCBF6: 24, 0x2BFCBC7: 40, 0x2BFDF3C: 18, 0x2BFC282: 42}


def predict(site, row, other, third):
    """Predict the edits to a successful baseline replay. Leave every other field intact."""
    out = row.copy()
    base = int(row["base"])
    if site == 0x2BFF858:
        # Reverse the queue transfer. Selection can still fail before it.
        payer = row["payer"]
        separate = payer == other
        if (int(row["other"]) if separate else base) >= 500:
            spot = "0=399950000:0:0" if separate else "0=399900000:0:0"
            out.update(result="0x105" if separate else "0x106", balance=str(base + 500),
                       net="9000500", sender=spot, system="absent",
                       payer_rows="0=0:0:0" if separate else ("-" if payer == "-" else spot))
        return out

    if site == 0x2BFC282:
        # The accounting mark changes on a paid fee, even when the result and balances agree.
        if row["result"] == "tag:0x1a2":
            cents, mark = row["sender_record"].split("/")
            if mark != "0":
                raise ValueError("expected a cleared baseline mark")
            out["sender_record"] = cents + "/1"
        return out

    token, spot = row["token"], int(row["spot"])
    if site == 0x2BFCBC7 and token == third:
        # Inverted collateral matching lets the third token use the main balance.
        if row["vault"] == "0":
            out["result"] = "tag:0x15"
        else:
            out.update(result="tag:0x1a2", balance=str(base - 1), net="8999999",
                       sender="0=0:0:0,2=50:50:0", receiver="2=100:0:0",
                       sender_record="0/0", receiver_record="0/0", fees="0=107")
        return out

    # The exact-availability pairs are (1000000,0) and (1000001,1).
    # Full spot cover bypasses the selection branch.
    if base - int(row["reserve"]) != 1_000_000 or spot >= 200_000_000 or token == third:
        return out
    if site in (0x2BFCBF6, 0x2BFCBC7):
        if token == "PURR":
            # The next quote still succeeds, switching the fee map to token 2.
            out.update(result="tag:0x1a2", balance=str(base), net="9000000",
                       sender="0=0:0:0,1=0:0:0,2=50:50:50000000",
                       receiver="1=0:0:0", sender_record="0/0", receiver_record="0/0",
                       fees="0=7,2=100")
        else:
            out.update(result="tag:0x105", balance=str(base), net="9000000",
                       sender=f"0={spot}:0:0,2=150:50:0", receiver="absent",
                       sender_record="0/" + row["mark"], receiver_record="-", fees="0=7")
    elif site == 0x2BFDF3C and row["vault"] != "0":
        # Reversing the spot caller moves 100 million units in the wrong
        # direction where available. PURR has no USDC to move.
        usdc = token == "USDC"
        out.update(result="tag:0x105" if usdc else "tag:0x106",
                   balance=str(base + (1_000_000 if usdc else 0)),
                   net="10000000" if usdc else "9000000",
                   sender=f"0={spot - 100_000_000 if usdc else 0}:0:0,2=150:50:0",
                   receiver="absent", sender_record="0/" + row["mark"], receiver_record="-", fees="0=7")
    return out


def check(site, reference, changed, other, third):
    if site not in EXPECTED or changed == reference:
        raise ValueError(f"no control effect at {site:#x}")
    header, *rows = reference.splitlines()
    keys = header.split("\t")
    if len(rows) != (12 if site == 0x2BFF858 else 80) or len(set(keys)) != len(keys):
        raise ValueError("unexpected control inputs")
    actual = changed.splitlines()
    if not actual or actual[0] != header or len(actual) != len(rows) + 1 or changed != "\n".join(actual) + "\n":
        raise ValueError("control table shape")
    count = 0
    for i, raw in enumerate(rows, 1):
        before = dict(zip(keys, raw.split("\t"), strict=True))
        expected = predict(site, before, other, third)
        if actual[i] != "\t".join(expected[k] for k in keys):
            raise ValueError(f"unexpected effect at {site:#x}, request {i}")
        count += raw != actual[i]
    if count != EXPECTED[site]:
        raise ValueError(f"control count at {site:#x}")
    return count
