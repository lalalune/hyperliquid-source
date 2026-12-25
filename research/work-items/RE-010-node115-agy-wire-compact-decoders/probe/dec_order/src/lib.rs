#![forbid(unsafe_code)]
#![allow(dead_code)]
#[repr(align(16))]
pub enum Error { V0(String), V1([u128; 6]), V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32, V33, V34, V35, V36, V37, V38, V39, V40, V41, V42, V43, V44, V45, V46, V47, V48, V49, V50, V51, V52, V53, V54, V55, V56, V57, V58, V59, V60, V61(String), V62(String), V63(String), V64(String), V65(String), V66(String), V67(String), V68(String), V69(String), V70(String), V71(String), V72(String), V73(String), V74(String), V75(String), V76(String), V77(String), V78(String), V79(String), V80(String), V81(String), V82(String), V83(String), V84(String), V85(String), V86(String), V87(String), V88(String), V89(String), V90(String), V91(String), V92(String), V93(String), V94(String), V95(String), V96(String), V97(String), V98(String), V99(String), V100(String), V101(String), V102(String), V103(String), V104(String), V105, V106, V107(String), V108(String), V109(String), V110(String), V111(String), V112(String), V113(String), V114(String), V115(String), V116(String), V117(String), V118(String), V119(String), V120(String), V121(String), V122(String), V123(String), V124(String), V125(String), V126(String), V127(String), V128(String), V129(String), V130(String), V131(String), V132(String), V133(String), V134(Vec<u8>), V135(Vec<u8>), V136(u8), V137(String), V138(String), V139(String), V140(String), V141(String), V142(String), V143(String), V144(String), V145(String), V146(String), V147(String), V148(String), V149(String), V150(String), V151(String), V152(String), V153(String), V154(String), V155(String), V156(String), V157(String), V158(String), V159(String), V160(String), V161(String), V162(String), V163(String), V164(String), V165(String), V166(String), V167(String), V168(String), V169(String), V170(String), V171(String), V172(String), V173(String), V174(String), V175(String), V176(String), V177(String), V178(String), V179(String), V180(String), V181(String), V182(String), V183(String), V184(String), V185(String), V186(String), V187(String), V188(String), V189(String), V190(String), V191(String), V192(String), V193(String), V194(String), V195(String), V196(String), V197(String), V198(String), V199(String), V200(String), V201(String), V202(String), V203(String), V204(String), V205(String), V206(String), V207(String), V208(String), V209(String), V210(String), V211(String), V212(String), V213(String), V214(String), V215(String), V216(String), V217(String), V218(String), V219(String), V220(String), V221(String), V222(String), V223(String), V224(String), V225(String), V226(String), V227(String), V228(String), V229(String), V230(String), V231(String), V232(String), V233(String), V234(String), V235(String), V236(String), V237(String), V238(String), V239(String), V240(String), V241, V242, V243, V244, V245, V246, V247, V248, V249, V250, V251, V252, V253, V254, V255, V256, V257, V258, V259, V260, V261, V262, V263, V264, V265, V266, V267, V268, V269, V270, V271, V272, V273, V274, V275, V276, V277, V278, V279, V280, V281, V282, V283, V284, V285, V286, V287, V288, V289, V290, V291, V292, V293, V294, V295, V296, V297, V298, V299, V300, V301, V302, V303, V304, V305, V306, V307, V308, V309, V310, V311, V312, V313, V314, V315, V316, V317, V318, V319, V320, V321, V322, V323, V324, V325, V326, V327, V328, V329, V330, V331, V332, V333, V334, V335, V336, V337, V338, V339, V340, V341, V342, V343, V344, V345, V346, V347, V348, V349, V350, V351, V352, V353, V354, V355, V356, V357, V358, V359, V360, V361, V362, V363, V364, V365, V366, V367, V368, V369, V370, V371, V372, V373, V374, V375, V376, V377, V378, V379, V380, V381, V382, V383, V384, V385, V386, V387, V388, V389, V390, V391, V392, V393, V394, V395, V396, V397, V398, V399, V400, V401, V402, V403, V404, V405, V406, V407, V408, V409, V410, V411, V412, V413, V414, V415, V416, V417 }


#[derive(Clone, Copy)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Clone, Copy)]
pub enum Tpsl { Tp, Sl }
#[derive(Clone, Copy)]
pub struct Trigger { pub is_market: bool, pub trigger_px: u64, pub tpsl: Tpsl }
#[derive(Clone, Copy)]
pub enum OrderType { Limit { tif: Tif }, Trigger(Trigger) }

pub struct Order {
    pub asset: u32,
    pub is_buy: bool,
    pub limit_px: u64,
    pub sz: u64,
    pub reduce_only: bool,
    pub order_type: OrderType,
    pub cloid: Option<[u8; 16]>,
}

#[inline(always)]
fn checked_u64(v: u64) -> Option<u64> {
    if v < i64::MAX as u64 { Some(v) } else { None }
}

#[inline(never)]
fn bytes_err(b: &[u8]) -> Error { Error::V134(b.to_vec()) }

#[inline(never)]
pub fn decode_order(bytes: &[u8]) -> Result<Order, Error> {
    let err = || Error::V134(bytes.to_vec());
    let (&asset_bytes, rest) = bytes.split_first_chunk::<4>().ok_or_else(|| Error::V134(bytes.to_vec()))?;
    let (&limit_px_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(|| Error::V134(bytes.to_vec()))?;
    let (&sz_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(|| Error::V134(bytes.to_vec()))?;
    let (&flags, rest) = rest.split_first().ok_or_else(|| Error::V134(bytes.to_vec()))?;
    let asset = u32::from_be_bytes(asset_bytes);

    let (trigger_px, rest) = match rest.len() {
        0 | 16 => (None, rest),
        8 | 24 => {
            let (tpx_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(err)?;
            (Some(checked_u64(u64::from_be_bytes(*tpx_bytes)).ok_or(Error::V105)?), rest)
        }
        _ => return Err(bytes_err(bytes)),
    };
    let cloid = if rest.is_empty() {
        None
    } else {
        let (&c, rest) = rest.split_first_chunk::<16>().ok_or_else(err)?;
        if !rest.is_empty() {
            return Err(bytes_err(bytes));
        }
        Some(c)
    };

    let limit_px = checked_u64(u64::from_be_bytes(limit_px_bytes)).ok_or(Error::V105)?;
    let sz = checked_u64(u64::from_be_bytes(sz_bytes)).ok_or(Error::V106)?;
    let order_type_bits = (flags >> 2) & 0xf;
    let tpx_val = trigger_px.unwrap_or(0);
        let order_type = match order_type_bits {
        1 => OrderType::Limit { tif: Tif::Alo },
        2 => OrderType::Limit { tif: Tif::Gtc },
        3 => OrderType::Limit { tif: Tif::Ioc },
        4 => OrderType::Trigger(Trigger { is_market: true, trigger_px: tpx_val, tpsl: Tpsl::Tp }),
        5 => OrderType::Trigger(Trigger { is_market: false, trigger_px: tpx_val, tpsl: Tpsl::Tp }),
        6 => OrderType::Trigger(Trigger { is_market: true, trigger_px: tpx_val, tpsl: Tpsl::Sl }),
        7 => OrderType::Trigger(Trigger { is_market: false, trigger_px: tpx_val, tpsl: Tpsl::Sl }),
        8 => OrderType::Limit { tif: Tif::FrontendMarket },
        9 => OrderType::Limit { tif: Tif::LiquidationMarket },
        x => return Err(Error::V136(x)),
    };
    let expect_trigger = matches!(order_type, OrderType::Trigger(_));
    let has_cloid = ((flags >> 6) & 1) != 0;
    if trigger_px.is_some() != expect_trigger || has_cloid != cloid.is_some() {
        return Err(Error::V135(bytes.to_vec()));
    }
    
    let is_buy = (flags & 1) != 0;
    let reduce_only = ((flags >> 1) & 1) != 0;
    Ok(Order { asset, is_buy, limit_px, sz, reduce_only, order_type, cloid })
}
#[inline(never)]
pub fn drop_err(e: Error) { std::hint::black_box(e); }

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_order(asset: u32, px: u64, sz: u64, flags: u8, tpx: Option<u64>, cloid: Option<[u8; 16]>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&asset.to_be_bytes());
        out.extend_from_slice(&px.to_be_bytes());
        out.extend_from_slice(&sz.to_be_bytes());
        out.push(flags);
        if let Some(t) = tpx { out.extend_from_slice(&t.to_be_bytes()); }
        if let Some(c) = cloid { out.extend_from_slice(&c); }
        out
    }

    #[test]
    fn decode_limit_and_trigger_with_cloid() {
        // Limit Alo (bits=1), is_buy=true, reduce_only=false, no cloid
        let raw = mk_order(7, 123_456, 500, (1 << 2) | 1, None, None);
        let o = decode_order(&raw).ok().expect("valid limit");
        assert_eq!((o.asset, o.limit_px, o.sz, o.is_buy, o.reduce_only, o.cloid), (7, 123_456, 500, true, false, None));
        assert!(matches!(o.order_type, OrderType::Limit { tif: Tif::Alo }));

        // Trigger TP market (bits=4), reduce_only=true, has_cloid=true
        let cloid = [0xABu8; 16];
        let raw2 = mk_order(3, 1000, 2000, (1 << 6) | (4 << 2) | 2, Some(999), Some(cloid));
        let o2 = decode_order(&raw2).ok().expect("valid trigger+cloid");
        assert_eq!((o2.asset, o2.is_buy, o2.reduce_only, o2.cloid), (3, false, true, Some(cloid)));
        assert!(matches!(o2.order_type, OrderType::Trigger(Trigger { is_market: true, trigger_px: 999, tpsl: Tpsl::Tp })));
    }

    #[test]
    fn reject_bad_lengths_and_bounds() {
        assert!(matches!(decode_order(&[]), Err(Error::V134(v)) if v.is_empty()));
        assert!(matches!(decode_order(&[0u8; 20]), Err(Error::V134(v)) if v.len() == 20));
        assert!(matches!(decode_order(&[0u8; 22]), Err(Error::V134(v)) if v.len() == 22));
        // limit_px >= i64::MAX -> V105
        let raw_px = mk_order(1, i64::MAX as u64, 1, 1 << 2, None, None);
        assert!(matches!(decode_order(&raw_px), Err(Error::V105)));
        // sz >= i64::MAX -> V106
        let raw_sz = mk_order(1, 1, i64::MAX as u64, 1 << 2, None, None);
        assert!(matches!(decode_order(&raw_sz), Err(Error::V106)));
        // bad order_type nibble -> V136
        let raw_ot = mk_order(1, 1, 1, 0, None, None);
        assert!(matches!(decode_order(&raw_ot), Err(Error::V136(0))));
        // limit order with unexpected trigger_px -> V135
        let raw_mis = mk_order(1, 1, 1, 1 << 2, Some(5), None);
        assert!(matches!(decode_order(&raw_mis), Err(Error::V135(_))));
    }
}
