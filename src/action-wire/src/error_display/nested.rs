// #115 nested Display literals extracted by RE-005-node115-action-error-arguments/probes.py.

pub(super) fn event(selector: u8) -> Option<&'static str> {
    match selector {
        0 => Some("Deposit"),
        1 => Some("InvalidatedWithdrawal"),
        2 => Some("RequestedWithdrawal"),
        3 => Some("FinalizedWithdrawal"),
        4 => Some("FinalizedValidatorSetUpdate"),
        5 => Some("RequestedValidatorSetUpdateEvent"),
        _ => None,
    }
}

pub(super) fn cancel(selector: u8) -> Option<&'static str> {
    match selector {
        0 => Some("Order was never placed, already canceled, or filled."),
        1 => Some("Order not eligible for fast cancel."),
        _ => None,
    }
}

pub(super) fn borrow(selector: u8) -> Option<&'static str> {
    match selector {
        0 => Some("Invalid token"),
        1 => Some("Insufficient collateral for operation"),
        2 => Some("Insufficient balance"),
        3 => Some("Exceeded cap for asset"),
        4 => Some("Utilization limit reached for asset"),
        5 => Some("Only supplying is enabled"),
        6 => Some("Only borrowable tokens can be supplied"),
        7 => Some("Minimum amount supplied is $1"),
        8 => Some("Insufficient spot balance for operation"),
        9 => Some("Too many operations"),
        10 => Some("Operation not allowed"),
        11 => Some("Invalid index"),
        12 => Some("Internal error"),
        _ => None,
    }
}

pub(super) fn outcome(selector: u8) -> Option<&'static str> {
    match selector {
        0 => Some("Invalid question"),
        1 => Some("Invalid amount"),
        2 => Some("Insufficient quote token balance"),
        3 => Some("Insufficient outcome balance"),
        4 => Some("Outcome not in question"),
        5 => Some("Cannot negate fallback outcome"),
        6 => Some("Cannot split fallback outcome"),
        7 => Some("Internal"),
        8 => Some("Unexpected"),
        9 => Some("Outcome already has supply"),
        _ => None,
    }
}

pub(super) fn order(selector: u8) -> Option<&'static str> {
    match selector {
        0 => Some("Price must be divisible by tick size."),
        3 => Some("Insufficient margin to place order."),
        4 => Some("Order would exceed maximum position size for current leverage. Reduce leverage to increase maximum position size."),
        5 => Some("Reduce only order would increase position."),
        7 => Some("Post only order would have immediately matched."),
        8 => Some("Order could not immediately match against any resting orders."),
        9 => Some("Invalid TP/SL price."),
        10 => Some("No liquidity available for market order."),
        11 => Some("Cannot increase position when open interest is at cap."),
        12 => Some("Cannot flip position when open interest is at cap."),
        13 => Some("Cannot place order 0.01 more aggressive than oracle when open interest is at cap."),
        14 => Some("Open interest is increasing too quickly. Try again in a few seconds."),
        15 => Some("Asset open interest is at cap."),
        16 => Some("Asset size-denominated open interest is at cap."),
        17 => Some("Perp DEX open interest is at cap."),
        18 => Some("Insufficient spot balance"),
        19 => Some("Price too far from oracle"),
        20 => Some("Outcome has been settled"),
        21 => Some("Cross margin currently only supports reduce-only orders"),
        22 => Some("Cross margin disabled"),
        23 => Some("Halted"),
        24 => Some("Too many open orders"),
        25 => Some("Invalid priority rate for order"),
        26 => Some("Priority ALO orders cannot be reduce only."),
        _ => None,
    }
}

pub(super) fn eth(selector: u8) -> Option<&'static str> {
    match selector {
        0 => Some("empty transaction data"),
        1 => Some("failed to decode signed transaction"),
        2 => Some("invalid transaction signature"),
        4 => Some("header not found"),
        6 => Some("pruned history unavailable"),
        7 => Some("receipts not found"),
        8 => Some("unknown block or tx index"),
        9 => Some("invalid block range"),
        11 => Some("distance to target block exceeds maximum proof window"),
        12 => Some("prevrandao not in the EVM's environment after merge"),
        13 => Some("excess blob gas missing in the EVM's environment after Cancun"),
        14 => Some("both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified"),
        19 => Some("transaction not found"),
        20 => Some("unsupported"),
        22 => Some("invalid tracer config"),
        23 => Some("invalid reward percentiles"),
        24 => Some("internal blocking task error"),
        25 => Some("internal eth error"),
        28 => Some("both \"data\" and \"input\" are set and not equal. Please use \"input\" to pass transaction call data"),
        33 => Some("Batch transaction sender channel closed"),
        35 => Some("Block access list not available for pre-Amsterdam blocks"),
        _ => None,
    }
}
