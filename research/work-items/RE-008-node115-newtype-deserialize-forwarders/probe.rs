use std::marker::PhantomData;

pub enum Error { Io(std::io::Error), Syntax(String), Depth, Other(u64, u64) }

pub trait Visitor<'de>: Sized {
    type Value;
    fn visit_u64(self, v: u64) -> Result<Self::Value, Error>;
}

pub struct De<'a> { pub buf: &'a [u8], pub depth: u8 }

impl<'a> De<'a> {
    #[inline(never)]
    pub fn deserialize_newtype_struct<'de, V: Visitor<'de>>(&mut self, name: &'static str, visitor: V) -> Result<V::Value, Error> {
        if name.len() == 10 && name.as_bytes() == b"_ExtStruct" { return Err(Error::Depth); }
        if self.depth == 0 { return Err(Error::Other(name.len() as u64, 1)); }
        self.depth -= 1;
        let (&b, rest) = self.buf.split_first().ok_or(Error::Depth)?;
        self.buf = rest;
        let r = visitor.visit_u64(b as u64);
        self.depth += 1;
        r
    }
}

macro_rules! newtype {
    ($t:ident, $v:ident, $f:ident) => {
        pub struct $t(pub u64);
        struct $v<'de> { marker: PhantomData<$t>, lifetime: PhantomData<&'de ()> }
        impl<'de> Visitor<'de> for $v<'de> {
            type Value = $t;
            fn visit_u64(self, v: u64) -> Result<$t, Error> { Ok($t(v)) }
        }
        impl $t {
            pub fn deserialize<'a>(d: &mut De<'a>) -> Result<$t, Error> {
                d.deserialize_newtype_struct(stringify!($t), $v { marker: PhantomData, lifetime: PhantomData })
            }
        }
        #[used]
        pub static $f: for<'a, 'b> fn(&'b mut De<'a>) -> Result<$t, Error> = $t::deserialize;
    };
}

newtype!(Nonce, NonceVisitor, NONCE);
newtype!(Round, RoundVisitor, ROUND);
newtype!(BridgeEpoch, BridgeEpochVisitor, BRIDGE_EPOCH);
newtype!(FpDecimal, FpDecimalVisitor, FP_DECIMAL);
newtype!(Decibps, DecibpsVisitor, DECIBPS);
newtype!(Oid, OidVisitor, OID);
newtype!(TwapId, TwapIdVisitor, TWAP_ID);
