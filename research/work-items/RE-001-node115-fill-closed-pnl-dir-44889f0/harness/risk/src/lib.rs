#![forbid(unsafe_code)]

use l1::{div_sz, px_nonzero_to_f, px_to_f, sat_add_i64, sz_nonzero_to_f, sz_to_f, PerpMeta, Side};

#[derive(Clone, Copy)]
pub struct FillClosedPnlArgs<'a> {
    pub start_entry_ntl: Option<u64>,
    pub meta: &'a PerpMeta,
    pub asset: usize,
    pub px: u64,
    pub sz: u64,
    pub start_pos: i64,
    pub user: [u8; 20],
    pub side: Side,
}

#[inline]
fn same_sign_i64(start: i64, end: i64) -> bool {
    let lt = start < 0;
    let gt = start > 0;
    let le = start <= 0;
    let ez = end == 0;
    let le_case = (ez ^ lt) & le;
    std::hint::select_unpredictable(end > 0, gt, le_case)
}

#[inline(never)]
pub fn closed_pnl_and_dir(args: FillClosedPnlArgs<'_>) -> (f64, &'static str) {
    let asset = args.asset;
    let side = args.side;
    let px = args.px;
    let sz = args.sz;
    let start_pos = args.start_pos;
    let start_entry_ntl = args.start_entry_ntl;
    let meta = args.meta;

    let sz_f = sz_to_f(sz, asset, meta);
    let px_f = px_to_f(px, asset, meta);

    let sz_i64 = i64::try_from(sz).unwrap();
    let signed_sz = match side {
        Side::Bid => sz_i64,
        Side::Ask => -sz_i64,
    };
    let end_pos = sat_add_i64(start_pos, signed_sz);

    let same_sign = same_sign_i64(start_pos, end_pos);

    let closed_pnl = match start_entry_ntl {
        None => 0.0,
        Some(entry_ntl) => {
            if entry_ntl == 0 {
                0.0
            } else {
                let abs_start = start_pos.unsigned_abs();
                if let Some(entry_px) = div_sz(entry_ntl, abs_start) {
                    let entry_px_f = px_nonzero_to_f(entry_px, asset, meta);
                    let closed_sz = if end_pos == 0 {
                        sz_f
                    } else if same_sign {
                        let directed = match side {
                            Side::Bid => Some(start_pos),
                            Side::Ask => 0i64.checked_sub(start_pos),
                        };
                        if directed.is_some_and(|x| x < 0) {
                            sz_f
                        } else {
                            0.0
                        }
                    } else {
                        sz_nonzero_to_f(abs_start, asset, meta)
                    };
                    let signed_closed_sz = match side {
                        Side::Bid => closed_sz,
                        Side::Ask => -closed_sz,
                    };
                    (entry_px_f - px_f) * signed_closed_sz
                } else {
                    0.0
                }
            }
        }
    };

    let is_open_side = start_pos == 0 || same_sign;
    let is_growing = if same_sign {
        start_pos.unsigned_abs() <= end_pos.unsigned_abs()
    } else {
        true
    };
    let dir = if end_pos != 0 && is_growing {
        if is_open_side {
            match side {
                Side::Bid => "Open Long",
                Side::Ask => "Open Short",
            }
        } else {
            match side {
                Side::Bid => "Short > Long",
                Side::Ask => "Long > Short",
            }
        }
    } else {
        match side {
            Side::Bid => "Close Short",
            Side::Ask => "Close Long",
        }
    };

    (closed_pnl, dir)
}
