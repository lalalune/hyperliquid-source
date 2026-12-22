/// Fields in memory order; `serialize` writes them in the order seen in the target.
#[repr(C)]
pub struct OrderLimits {
    pub r#tto: Opaque<1, 72>,
    pub r#otq: Opaque<2, 72>,
    pub r#ots: Opaque<3, 72>,
    pub r#qts: Opaque<4, 72>,
    pub r#tem: Opaque<5, 32>,
    pub r#dts: Opaque<6, 32>,
    pub r#nou: Count,
    pub r#nqu: Count,
    pub r#fs: f64,
    pub r#ndo: u64,
    pub r#mut: u64,
    pub r#mdo: u64,
    pub r#mdod: u64,
    pub r#mnd: u64,
    pub r#mao: u64,
    pub r#mnao: u64,
    pub r#mnaq: u64,
    pub r#utd: Opaque<7, 24>,
    pub r#l: bool,
    pub r#uoa: bool,
    pub r#den: bool,
}

impl Serialize for OrderLimits {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("OrderLimits", 21)?;
        st.serialize_field("nou", &self.r#nou)?;
        st.serialize_field("nqu", &self.r#nqu)?;
        st.serialize_field("fs", &self.r#fs)?;
        st.serialize_field("l", &self.r#l)?;
        st.serialize_field("ndo", &self.r#ndo)?;
        st.serialize_field("mut", &self.r#mut)?;
        st.serialize_field("uoa", &self.r#uoa)?;
        st.serialize_field("mdo", &self.r#mdo)?;
        st.serialize_field("mdod", &self.r#mdod)?;
        st.serialize_field("mnd", &self.r#mnd)?;
        st.serialize_field("mao", &self.r#mao)?;
        st.serialize_field("mnao", &self.r#mnao)?;
        st.serialize_field("mnaq", &self.r#mnaq)?;
        st.serialize_field("den", &self.r#den)?;
        st.serialize_field("tem", &self.r#tem)?;
        st.serialize_field("dts", &self.r#dts)?;
        st.serialize_field("utd", &self.r#utd)?;
        st.serialize_field("tto", &self.r#tto)?;
        st.serialize_field("otq", &self.r#otq)?;
        st.serialize_field("ots", &self.r#ots)?;
        st.serialize_field("qts", &self.r#qts)?;
        st.end()
    }
}

/// Fields in memory order; `serialize` writes them in the order seen in the target.
#[repr(C)]
pub struct BookFlags {
    pub r#b: Opaque<8, 88>,
    pub r#r: Opaque<9, 48>,
    pub r#u: Opaque<10, 32>,
    pub r#bog: Opaque<11, 16>,
    pub r#pmdl: Opaque<999, 16>,
    pub r#pml: Opaque<999, 16>,
    pub r#ubgl: Opaque<999, 16>,
    pub r#ubul: Opaque<999, 16>,
    pub r#uobc: Opaque<12, 24>,
    pub r#pmmt: u64,
    pub r#pmmu: u64,
    pub r#pmv: Volume,
    pub r#pma: i64,
    pub r#p: f64,
    pub r#n: f64,
    pub r#mbs: Size,
    pub r#dp: bool,
    pub r#du: bool,
    pub r#o: bool,
    pub r#os: bool,
    pub r#e: bool,
    pub r#bwo: bool,
}

impl Serialize for BookFlags {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("BookFlags", 22)?;
        st.serialize_field("dp", &self.r#dp)?;
        st.serialize_field("du", &self.r#du)?;
        st.serialize_field("o", &self.r#o)?;
        st.serialize_field("os", &self.r#os)?;
        st.serialize_field("pmmt", &self.r#pmmt)?;
        st.serialize_field("pmmu", &self.r#pmmu)?;
        st.serialize_field("e", &self.r#e)?;
        st.serialize_field("pmv", &self.r#pmv)?;
        st.serialize_field("pma", &self.r#pma)?;
        st.serialize_field("r", &self.r#r)?;
        st.serialize_field("p", &self.r#p)?;
        st.serialize_field("n", &self.r#n)?;
        st.serialize_field("b", &self.r#b)?;
        st.serialize_field("bog", &self.r#bog)?;
        st.serialize_field("pmdl", &self.r#pmdl)?;
        st.serialize_field("pml", &self.r#pml)?;
        st.serialize_field("uobc", &self.r#uobc)?;
        st.serialize_field("ubgl", &self.r#ubgl)?;
        st.serialize_field("ubul", &self.r#ubul)?;
        st.serialize_field("bwo", &self.r#bwo)?;
        st.serialize_field("mbs", &self.r#mbs)?;
        st.serialize_field("u", &self.r#u)?;
        st.end()
    }
}

/// Fields in memory order; `serialize` writes them in the order seen in the target.
#[repr(C)]
pub struct PriceState {
    pub r#uts: Opaque<13, 32>,
    pub r#apw: Price,
    pub r#mts: u64,
    pub r#nts: u64,
    pub r#ape: bool,
    pub r#tse: bool,
    pub r#scri: bool,
}

impl Serialize for PriceState {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("PriceState", 7)?;
        st.serialize_field("apw", &self.r#apw)?;
        st.serialize_field("ape", &self.r#ape)?;
        st.serialize_field("tse", &self.r#tse)?;
        st.serialize_field("mts", &self.r#mts)?;
        st.serialize_field("nts", &self.r#nts)?;
        st.serialize_field("uts", &self.r#uts)?;
        st.serialize_field("scri", &self.r#scri)?;
        st.end()
    }
}

/// Fields in memory order; `serialize` writes them in the order seen in the target.
#[repr(C)]
pub struct PriceStateNear {
    pub r#uts: Opaque<13, 32>,
    pub r#apw: NearPrice,
    pub r#mts: u64,
    pub r#nts: u64,
    pub r#ape: bool,
    pub r#tse: bool,
    pub r#scri: bool,
}

impl Serialize for PriceStateNear {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("PriceState", 7)?;
        st.serialize_field("apw", &self.r#apw)?;
        st.serialize_field("ape", &self.r#ape)?;
        st.serialize_field("tse", &self.r#tse)?;
        st.serialize_field("mts", &self.r#mts)?;
        st.serialize_field("nts", &self.r#nts)?;
        st.serialize_field("uts", &self.r#uts)?;
        st.serialize_field("scri", &self.r#scri)?;
        st.end()
    }
}
