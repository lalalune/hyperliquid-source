//! The top-level state record read by the ABCI state decoding thread.
use super::*;

/// Stand-in for the 10,152-byte exchange state. Only what the record reader sees is modelled:
/// size 0x27a8, alignment 8, a four-byte niche at offset 0 (Result::Err is tag 2) and drop glue
/// that is called out of line. The drop body is filler code, long enough that drop_in_place::<Exchange>
/// stays a separate local function that is called directly, as in node 115; it may panic, so
/// calls to it unwind like the real drop glue.
pub struct Exchange<M = ()> { pub k: Option<u32>, pub a: [u64; 1268], pub m: PhantomData<M> }
impl<M> Drop for Exchange<M> {
    #[inline(always)]
    fn drop(&mut self) {
        let a = &mut self.a;
        a[0] = a[0].rotate_left(1) ^ a[5];
        a[3] = a[3].rotate_left(2) ^ a[12];
        a[6] = a[6].rotate_left(3) ^ a[19];
        a[9] = a[9].rotate_left(4) ^ a[26];
        a[12] = a[12].rotate_left(5) ^ a[33];
        a[15] = a[15].rotate_left(6) ^ a[40];
        a[18] = a[18].rotate_left(7) ^ a[47];
        a[21] = a[21].rotate_left(8) ^ a[54];
        a[24] = a[24].rotate_left(9) ^ a[61];
        a[27] = a[27].rotate_left(10) ^ a[68];
        a[30] = a[30].rotate_left(11) ^ a[75];
        a[33] = a[33].rotate_left(12) ^ a[82];
        a[36] = a[36].rotate_left(13) ^ a[89];
        a[39] = a[39].rotate_left(14) ^ a[96];
        a[42] = a[42].rotate_left(15) ^ a[103];
        a[45] = a[45].rotate_left(16) ^ a[110];
        a[48] = a[48].rotate_left(17) ^ a[117];
        a[51] = a[51].rotate_left(18) ^ a[124];
        a[54] = a[54].rotate_left(19) ^ a[131];
        a[57] = a[57].rotate_left(20) ^ a[138];
        a[60] = a[60].rotate_left(21) ^ a[145];
        a[63] = a[63].rotate_left(22) ^ a[152];
        a[66] = a[66].rotate_left(23) ^ a[159];
        a[69] = a[69].rotate_left(24) ^ a[166];
        a[72] = a[72].rotate_left(25) ^ a[173];
        a[75] = a[75].rotate_left(26) ^ a[180];
        a[78] = a[78].rotate_left(27) ^ a[187];
        a[81] = a[81].rotate_left(28) ^ a[194];
        a[84] = a[84].rotate_left(29) ^ a[201];
        a[87] = a[87].rotate_left(30) ^ a[208];
        a[90] = a[90].rotate_left(31) ^ a[215];
        a[93] = a[93].rotate_left(32) ^ a[222];
        a[96] = a[96].rotate_left(33) ^ a[229];
        a[99] = a[99].rotate_left(34) ^ a[236];
        a[102] = a[102].rotate_left(35) ^ a[243];
        a[105] = a[105].rotate_left(36) ^ a[250];
        a[108] = a[108].rotate_left(37) ^ a[257];
        a[111] = a[111].rotate_left(38) ^ a[264];
        a[114] = a[114].rotate_left(39) ^ a[271];
        a[117] = a[117].rotate_left(40) ^ a[278];
        a[120] = a[120].rotate_left(41) ^ a[285];
        a[123] = a[123].rotate_left(42) ^ a[292];
        a[126] = a[126].rotate_left(43) ^ a[299];
        a[129] = a[129].rotate_left(44) ^ a[306];
        a[132] = a[132].rotate_left(45) ^ a[313];
        a[135] = a[135].rotate_left(46) ^ a[320];
        a[138] = a[138].rotate_left(47) ^ a[327];
        a[141] = a[141].rotate_left(48) ^ a[334];
        a[144] = a[144].rotate_left(49) ^ a[341];
        a[147] = a[147].rotate_left(50) ^ a[348];
        a[150] = a[150].rotate_left(51) ^ a[355];
        a[153] = a[153].rotate_left(52) ^ a[362];
        a[156] = a[156].rotate_left(53) ^ a[369];
        a[159] = a[159].rotate_left(54) ^ a[376];
        a[162] = a[162].rotate_left(55) ^ a[383];
        a[165] = a[165].rotate_left(56) ^ a[390];
        a[168] = a[168].rotate_left(57) ^ a[397];
        a[171] = a[171].rotate_left(58) ^ a[404];
        a[174] = a[174].rotate_left(59) ^ a[411];
        a[177] = a[177].rotate_left(60) ^ a[418];
        a[180] = a[180].rotate_left(61) ^ a[425];
        a[183] = a[183].rotate_left(1) ^ a[432];
        a[186] = a[186].rotate_left(2) ^ a[439];
        a[189] = a[189].rotate_left(3) ^ a[446];
        a[192] = a[192].rotate_left(4) ^ a[453];
        a[195] = a[195].rotate_left(5) ^ a[460];
        a[198] = a[198].rotate_left(6) ^ a[467];
        a[201] = a[201].rotate_left(7) ^ a[474];
        a[204] = a[204].rotate_left(8) ^ a[481];
        a[207] = a[207].rotate_left(9) ^ a[488];
        a[210] = a[210].rotate_left(10) ^ a[495];
        a[213] = a[213].rotate_left(11) ^ a[502];
        a[216] = a[216].rotate_left(12) ^ a[509];
        a[219] = a[219].rotate_left(13) ^ a[516];
        a[222] = a[222].rotate_left(14) ^ a[523];
        a[225] = a[225].rotate_left(15) ^ a[530];
        a[228] = a[228].rotate_left(16) ^ a[537];
        a[231] = a[231].rotate_left(17) ^ a[544];
        a[234] = a[234].rotate_left(18) ^ a[551];
        a[237] = a[237].rotate_left(19) ^ a[558];
        a[240] = a[240].rotate_left(20) ^ a[565];
        a[243] = a[243].rotate_left(21) ^ a[572];
        a[246] = a[246].rotate_left(22) ^ a[579];
        a[249] = a[249].rotate_left(23) ^ a[586];
        a[252] = a[252].rotate_left(24) ^ a[593];
        a[255] = a[255].rotate_left(25) ^ a[600];
        a[258] = a[258].rotate_left(26) ^ a[607];
        a[261] = a[261].rotate_left(27) ^ a[614];
        a[264] = a[264].rotate_left(28) ^ a[621];
        a[267] = a[267].rotate_left(29) ^ a[628];
        a[270] = a[270].rotate_left(30) ^ a[635];
        a[273] = a[273].rotate_left(31) ^ a[642];
        a[276] = a[276].rotate_left(32) ^ a[649];
        a[279] = a[279].rotate_left(33) ^ a[656];
        a[282] = a[282].rotate_left(34) ^ a[663];
        a[285] = a[285].rotate_left(35) ^ a[670];
        a[288] = a[288].rotate_left(36) ^ a[677];
        a[291] = a[291].rotate_left(37) ^ a[684];
        a[294] = a[294].rotate_left(38) ^ a[691];
        a[297] = a[297].rotate_left(39) ^ a[698];
        a[300] = a[300].rotate_left(40) ^ a[705];
        a[303] = a[303].rotate_left(41) ^ a[712];
        a[306] = a[306].rotate_left(42) ^ a[719];
        a[309] = a[309].rotate_left(43) ^ a[726];
        a[312] = a[312].rotate_left(44) ^ a[733];
        a[315] = a[315].rotate_left(45) ^ a[740];
        a[318] = a[318].rotate_left(46) ^ a[747];
        a[321] = a[321].rotate_left(47) ^ a[754];
        a[324] = a[324].rotate_left(48) ^ a[761];
        a[327] = a[327].rotate_left(49) ^ a[768];
        a[330] = a[330].rotate_left(50) ^ a[775];
        a[333] = a[333].rotate_left(51) ^ a[782];
        a[336] = a[336].rotate_left(52) ^ a[789];
        a[339] = a[339].rotate_left(53) ^ a[796];
        a[342] = a[342].rotate_left(54) ^ a[803];
        a[345] = a[345].rotate_left(55) ^ a[810];
        a[348] = a[348].rotate_left(56) ^ a[817];
        a[351] = a[351].rotate_left(57) ^ a[824];
        a[354] = a[354].rotate_left(58) ^ a[831];
        a[357] = a[357].rotate_left(59) ^ a[838];
        a[360] = a[360].rotate_left(60) ^ a[845];
        a[363] = a[363].rotate_left(61) ^ a[852];
        a[366] = a[366].rotate_left(1) ^ a[859];
        a[369] = a[369].rotate_left(2) ^ a[866];
        a[372] = a[372].rotate_left(3) ^ a[873];
        a[375] = a[375].rotate_left(4) ^ a[880];
        a[378] = a[378].rotate_left(5) ^ a[887];
        a[381] = a[381].rotate_left(6) ^ a[894];
        a[384] = a[384].rotate_left(7) ^ a[901];
        a[387] = a[387].rotate_left(8) ^ a[908];
        a[390] = a[390].rotate_left(9) ^ a[915];
        a[393] = a[393].rotate_left(10) ^ a[922];
        a[396] = a[396].rotate_left(11) ^ a[929];
        a[399] = a[399].rotate_left(12) ^ a[936];
        a[402] = a[402].rotate_left(13) ^ a[943];
        a[405] = a[405].rotate_left(14) ^ a[950];
        a[408] = a[408].rotate_left(15) ^ a[957];
        a[411] = a[411].rotate_left(16) ^ a[964];
        a[414] = a[414].rotate_left(17) ^ a[971];
        a[417] = a[417].rotate_left(18) ^ a[978];
        a[420] = a[420].rotate_left(19) ^ a[985];
        a[423] = a[423].rotate_left(20) ^ a[992];
        a[426] = a[426].rotate_left(21) ^ a[999];
        a[429] = a[429].rotate_left(22) ^ a[1006];
        a[432] = a[432].rotate_left(23) ^ a[1013];
        a[435] = a[435].rotate_left(24) ^ a[1020];
        a[438] = a[438].rotate_left(25) ^ a[1027];
        a[441] = a[441].rotate_left(26) ^ a[1034];
        a[444] = a[444].rotate_left(27) ^ a[1041];
        a[447] = a[447].rotate_left(28) ^ a[1048];
        a[450] = a[450].rotate_left(29) ^ a[1055];
        a[453] = a[453].rotate_left(30) ^ a[1062];
        a[456] = a[456].rotate_left(31) ^ a[1069];
        a[459] = a[459].rotate_left(32) ^ a[1076];
        a[462] = a[462].rotate_left(33) ^ a[1083];
        a[465] = a[465].rotate_left(34) ^ a[1090];
        a[468] = a[468].rotate_left(35) ^ a[1097];
        a[471] = a[471].rotate_left(36) ^ a[1104];
        a[474] = a[474].rotate_left(37) ^ a[1111];
        a[477] = a[477].rotate_left(38) ^ a[1118];
        if std::hint::black_box(a)[0] == 0 { panic!("exchange"); }
    }
}
struct ExchangeVisitor;
impl<'de> Visitor<'de> for ExchangeVisitor {
    type Value = Exchange;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("struct Exchange") }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Exchange, A::Error> {
        let k = s.next_element::<Option<u32>>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let mut a = [0u64; 1268];
        for x in a.iter_mut() { *x = s.next_element::<u64>()?.unwrap_or(0); }
        Ok(Exchange { k, a, m: PhantomData })
    }
}
impl<'de> Deserialize<'de> for Exchange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Exchange, D::Error> {
        d.deserialize_struct("Exchange", &["k", "a"], ExchangeVisitor)
    }
}
/// The state record: one boxed exchange.
#[derive(De)] pub struct AbciStateDe { pub exchange: Box<Exchange> }

#[cfg(feature = "all_roots")]
pub fn run(b: &[u8]) {
    use_it::<AbciStateDe>(b);
    use_it::<Exchange>(b);
}
