#![forbid(unsafe_code)]
//! Stand-in crate for node #115 0x38d96c0, the selector that decodes the action body of a signed
//! action (called from the signed-action decoder 0x38d8420 and from 0x3c263f0).
//!
//! Layout models, recovered from #115 (not the original type definitions):
//! * E is the 0x70-byte, 16-aligned error enum with a u16 tag; tag 418 (0x1a2) is the Ok niche of
//!   Result of X or E. The tags used here are the #115 values: 139 (0x8b) end of input, 178 (0xb2) bad
//!   selector byte, 192 (0xc0) wrapped rmp_serde error, 289 (0x121) third form not permitted.
//! * Action is 0xf0 bytes. Variant 20 holds an inner enum whose u64 tag takes 0..0x85; the other 91
//!   variants use tags 0x86.. (drop glue 0x38f74f0 computes the index as tag - 0x86). Tag 0xe2 is the
//!   Err niche of the Action result. Variant 14 (tag 0x94) carries the selector-1 body X
//!   (0x58 bytes, from 0x36ac420) and variant 52 (tag 0xba) the selector-2 body Y (0x68 bytes, from
//!   0x3c262a0). Field types are stand-ins with the recovered sizes.
//! * The callees (des = Deserialize for Action 0x36b6980, dec_x, dec_y) are opaque stubs.
#![allow(dead_code)]
use rmp_serde::decode::ReadRefReader;
#[repr(align(16))]
pub enum E { V0(String), V1([u64; 13]), V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32, V33, V34, V35, V36, V37, V38, V39, V40, V41, V42, V43, V44, V45, V46, V47, V48, V49, V50, V51, V52, V53, V54, V55, V56, V57, V58, V59, V60, V61(String), V62(String), V63(String), V64(String), V65(String), V66(String), V67(String), V68(String), V69(String), V70(String), V71(String), V72(String), V73(String), V74(String), V75(String), V76(String), V77(String), V78(String), V79(String), V80(String), V81(String), V82(String), V83(String), V84(String), V85(String), V86(String), V87(String), V88(String), V89(String), V90(String), V91(String), V92(String), V93(String), V94(String), V95(String), V96(String), V97(String), V98(String), V99(String), V100(String), V101(String), V102(String), V103(String), V104(String), V105(String), V106(String), V107(String), V108(String), V109(String), V110(String), V111(String), V112(String), V113(String), V114(String), V115(String), V116(String), V117(String), V118(String), V119(String), V120(String), V121(String), V122(String), V123(String), V124(String), V125(String), V126(String), V127(String), V128(String), V129(String), V130(String), V131(String), V132(String), V133(String), V134(String), V135(String), V136(String), V137(String), V138(String), V139, V140(String), V141(String), V142(String), V143(String), V144(String), V145(String), V146(String), V147(String), V148(String), V149(String), V150(String), V151(String), V152(String), V153(String), V154(String), V155(String), V156(String), V157(String), V158(String), V159(String), V160(String), V161(String), V162(String), V163(String), V164(String), V165(String), V166(String), V167(String), V168(String), V169(String), V170(String), V171(String), V172(String), V173(String), V174(String), V175(String), V176(String), V177(String), V178(u8), V179(String), V180(String), V181(String), V182(String), V183(String), V184(String), V185(String), V186(String), V187(String), V188(String), V189(String), V190(String), V191(String), V192(rmp_serde::decode::Error), V193(String), V194(String), V195(String), V196(String), V197(String), V198(String), V199(String), V200(String), V201(String), V202(String), V203(String), V204(String), V205(String), V206(String), V207(String), V208(String), V209(String), V210(String), V211(String), V212(String), V213(String), V214(String), V215(String), V216(String), V217(String), V218(String), V219(String), V220(String), V221(String), V222(String), V223(String), V224(String), V225(String), V226(String), V227(String), V228(String), V229(String), V230(String), V231(String), V232(String), V233(String), V234(String), V235(String), V236(String), V237(String), V238(String), V239(String), V240(String), V241, V242, V243, V244, V245, V246, V247, V248, V249, V250, V251, V252, V253, V254, V255, V256, V257, V258, V259, V260, V261, V262, V263, V264, V265, V266, V267, V268, V269, V270, V271, V272, V273, V274, V275, V276, V277, V278, V279, V280, V281, V282, V283, V284, V285, V286, V287, V288, V289, V290, V291, V292, V293, V294, V295, V296, V297, V298, V299, V300, V301, V302, V303, V304, V305, V306, V307, V308, V309, V310, V311, V312, V313, V314, V315, V316, V317, V318, V319, V320, V321, V322, V323, V324, V325, V326, V327, V328, V329, V330, V331, V332, V333, V334, V335, V336, V337, V338, V339, V340, V341, V342, V343, V344, V345, V346, V347, V348, V349, V350, V351, V352, V353, V354, V355, V356, V357, V358, V359, V360, V361, V362, V363, V364, V365, V366, V367, V368, V369, V370, V371, V372, V373, V374, V375, V376, V377, V378, V379, V380, V381, V382, V383, V384, V385, V386, V387, V388, V389, V390, V391, V392, V393, V394, V395, V396, V397, V398, V399, V400, V401, V402, V403, V404, V405, V406, V407, V408, V409, V410, V411, V412, V413, V414, V415, V416, V417 }
pub enum Enc { Rmp, X, Y }
impl TryFrom<u8> for Enc { type Error = E; fn try_from(t: u8) -> Result<Enc, E> { match t { 0 => Ok(Enc::Rmp), 1 => Ok(Enc::X), 2 => Ok(Enc::Y), x => Err(E::V178(x)) } } }
pub struct X { pub a: Vec<u64>, pub b: Vec<u64>, pub c: u64, pub d: [u64; 2], pub e: u64, pub f: u32, pub g: u32 }
pub struct Sig([u64; 9]);
pub struct MultiSigPayload {
    pub multi_sig_user: [u8; 20],
    pub outer_signer: [u8; 20],
    pub action: Box<Action>,
}
pub struct Y { pub h: [u8; 32], pub signatures: Vec<Sig>, pub payload: MultiSigPayload }
pub struct MultiSigWire {
    pub signatures: Vec<Sig>,
    pub payload_bytes: Vec<u8>,
    pub h: [u8; 32],
    pub multi_sig_user: [u8; 20],
    pub outer_signer: [u8; 20],
}
pub enum Inner { I0(String, [u64; 26]), I1(String, [u64; 26]), I2(String, [u64; 26]), I3(String, [u64; 26]), I4(String, [u64; 26]), I5(String, [u64; 26]), I6(String, [u64; 26]), I7(String, [u64; 26]), I8(String, [u64; 26]), I9(String, [u64; 26]), I10(String, [u64; 26]), I11(String, [u64; 26]), I12(String, [u64; 26]), I13(String, [u64; 26]), I14(String, [u64; 26]), I15(String, [u64; 26]), I16(String, [u64; 26]), I17(String, [u64; 26]), I18(String, [u64; 26]), I19(String, [u64; 26]), I20(String, [u64; 26]), I21(String, [u64; 26]), I22(String, [u64; 26]), I23(String, [u64; 26]), I24(String, [u64; 26]), I25(String, [u64; 26]), I26(String, [u64; 26]), I27(String, [u64; 26]), I28(String, [u64; 26]), I29(String, [u64; 26]), I30(String, [u64; 26]), I31(String, [u64; 26]), I32(String, [u64; 26]), I33(String, [u64; 26]), I34(String, [u64; 26]), I35(String, [u64; 26]), I36(String, [u64; 26]), I37(String, [u64; 26]), I38(String, [u64; 26]), I39(String, [u64; 26]), I40(String, [u64; 26]), I41(String, [u64; 26]), I42(String, [u64; 26]), I43(String, [u64; 26]), I44(String, [u64; 26]), I45(String, [u64; 26]), I46(String, [u64; 26]), I47(String, [u64; 26]), I48(String, [u64; 26]), I49(String, [u64; 26]), I50(String, [u64; 26]), I51(String, [u64; 26]), I52(String, [u64; 26]), I53(String, [u64; 26]), I54(String, [u64; 26]), I55(String, [u64; 26]), I56(String, [u64; 26]), I57(String, [u64; 26]), I58(String, [u64; 26]), I59(String, [u64; 26]), I60(String, [u64; 26]), I61(String, [u64; 26]), I62(String, [u64; 26]), I63(String, [u64; 26]), I64(String, [u64; 26]), I65(String, [u64; 26]), I66(String, [u64; 26]), I67(String, [u64; 26]), I68(String, [u64; 26]), I69(String, [u64; 26]), I70(String, [u64; 26]), I71(String, [u64; 26]), I72(String, [u64; 26]), I73(String, [u64; 26]), I74(String, [u64; 26]), I75(String, [u64; 26]), I76(String, [u64; 26]), I77(String, [u64; 26]), I78(String, [u64; 26]), I79(String, [u64; 26]), I80(String, [u64; 26]), I81(String, [u64; 26]), I82(String, [u64; 26]), I83(String, [u64; 26]), I84(String, [u64; 26]), I85(String, [u64; 26]), I86(String, [u64; 26]), I87(String, [u64; 26]), I88(String, [u64; 26]), I89(String, [u64; 26]), I90(String, [u64; 26]), I91(String, [u64; 26]), I92(String, [u64; 26]), I93(String, [u64; 26]), I94(String, [u64; 26]), I95(String, [u64; 26]), I96(String, [u64; 26]), I97(String, [u64; 26]), I98(String, [u64; 26]), I99(String, [u64; 26]), I100(String, [u64; 26]), I101(String, [u64; 26]), I102(String, [u64; 26]), I103(String, [u64; 26]), I104(String, [u64; 26]), I105(String, [u64; 26]), I106(String, [u64; 26]), I107(String, [u64; 26]), I108(String, [u64; 26]), I109(String, [u64; 26]), I110(String, [u64; 26]), I111(String, [u64; 26]), I112(String, [u64; 26]), I113(String, [u64; 26]), I114(String, [u64; 26]), I115(String, [u64; 26]), I116(String, [u64; 26]), I117(String, [u64; 26]), I118(String, [u64; 26]), I119(String, [u64; 26]), I120(String, [u64; 26]), I121(String, [u64; 26]), I122(String, [u64; 26]), I123(String, [u64; 26]), I124(String, [u64; 26]), I125(String, [u64; 26]), I126(String, [u64; 26]), I127(String, [u64; 26]), I128(String, [u64; 26]), I129(String, [u64; 26]), I130(String, [u64; 26]), I131(String, [u64; 26]), I132(String, [u64; 26]), I133(String, [u64; 26]) }
pub enum Action { B0(String, [u64; 26]), B1(String, [u64; 26]), B2(String, [u64; 26]), B3(String, [u64; 26]), B4(String, [u64; 26]), B5(String, [u64; 26]), B6(String, [u64; 26]), B7(String, [u64; 26]), B8(String, [u64; 26]), B9(String, [u64; 26]), B10(String, [u64; 26]), B11(String, [u64; 26]), B12(String, [u64; 26]), B13(String, [u64; 26]), A148(X), B15(String, [u64; 26]), B16(String, [u64; 26]), B17(String, [u64; 26]), B18(String, [u64; 26]), B19(String, [u64; 26]), A20(Inner), B21(String, [u64; 26]), B22(String, [u64; 26]), B23(String, [u64; 26]), B24(String, [u64; 26]), B25(String, [u64; 26]), B26(String, [u64; 26]), B27(String, [u64; 26]), B28(String, [u64; 26]), B29(String, [u64; 26]), B30(String, [u64; 26]), B31(String, [u64; 26]), B32(String, [u64; 26]), B33(String, [u64; 26]), B34(String, [u64; 26]), B35(String, [u64; 26]), B36(String, [u64; 26]), B37(String, [u64; 26]), B38(String, [u64; 26]), B39(String, [u64; 26]), B40(String, [u64; 26]), B41(String, [u64; 26]), B42(String, [u64; 26]), B43(String, [u64; 26]), B44(String, [u64; 26]), B45(String, [u64; 26]), B46(String, [u64; 26]), B47(String, [u64; 26]), B48(String, [u64; 26]), B49(String, [u64; 26]), B50(String, [u64; 26]), B51(String, [u64; 26]), A186(Y), B53(String, [u64; 26]), B54(String, [u64; 26]), B55(String, [u64; 26]), B56(String, [u64; 26]), B57(String, [u64; 26]), B58(String, [u64; 26]), B59(String, [u64; 26]), B60(String, [u64; 26]), B61(String, [u64; 26]), B62(String, [u64; 26]), B63(String, [u64; 26]), B64(String, [u64; 26]), B65(String, [u64; 26]), B66(String, [u64; 26]), B67(String, [u64; 26]), B68(String, [u64; 26]), B69(String, [u64; 26]), B70(String, [u64; 26]), B71(String, [u64; 26]), B72(String, [u64; 26]), B73(String, [u64; 26]), B74(String, [u64; 26]), B75(String, [u64; 26]), B76(String, [u64; 26]), B77(String, [u64; 26]), B78(String, [u64; 26]), B79(String, [u64; 26]), B80(String, [u64; 26]), B81(String, [u64; 26]), B82(String, [u64; 26]), B83(String, [u64; 26]), B84(String, [u64; 26]), B85(String, [u64; 26]), B86(String, [u64; 26]), B87(String, [u64; 26]), B88(String, [u64; 26]), B89(String, [u64; 26]), B90(String, [u64; 26]), B91(String, [u64; 26]) }

type De<'a> = rmp_serde::Deserializer<ReadRefReader<'a, [u8]>>;
#[inline(never)]
fn des_wire(d: &mut De<'_>, flag: bool) -> Result<MultiSigWire, rmp_serde::decode::Error> {
    if core::hint::black_box(flag) { panic!(); }
    core::hint::black_box(d);
    core::hint::black_box(Err(rmp_serde::decode::Error::OutOfRange))
}
#[inline(never)]
fn decode_action(b: &[u8], allow: bool) -> Result<Action, E> {
    if core::hint::black_box(allow) { panic!(); }
    core::hint::black_box(b);
    core::hint::black_box(Err(E::V3))
}
fn from_slice(bytes: &[u8]) -> Result<MultiSigWire, rmp_serde::decode::Error> {
    let mut de = rmp_serde::Deserializer::from_read_ref(bytes);
    de.set_max_depth(32);
    des_wire(&mut de, false)
}
#[inline(never)]
pub fn decode_multi_sig(bytes: &[u8]) -> Result<Y, E> {
    let MultiSigWire { signatures, payload_bytes, h, multi_sig_user, outer_signer } =
        from_slice(bytes).map_err(E::V192)?;
    let action = decode_action(&payload_bytes, false)?;
    Ok(Y { h, signatures, payload: MultiSigPayload { multi_sig_user, outer_signer, action: Box::new(action) } })
}
#[inline(never)]
pub fn keep_alive(b: &[u8], flag: bool) {
    let mut de = rmp_serde::Deserializer::from_read_ref(b);
    let _ = core::hint::black_box(des_wire(&mut de, flag));
    let _ = core::hint::black_box(decode_action(b, flag));
}
#[inline(never)]
pub fn drop_action(a: Action) { drop(a); }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_sizes_match_node115() {
        assert_eq!(core::mem::size_of::<E>(), 0x70);
        assert_eq!(core::mem::align_of::<E>(), 16);
        assert_eq!(core::mem::size_of::<Action>(), 0xf0);
        assert_eq!(core::mem::size_of::<Y>(), 0x68);
        assert_eq!(core::mem::size_of::<MultiSigWire>(), 0x78);
        assert_eq!(core::mem::size_of::<Result<Y, E>>(), 0x70);
    }
}
