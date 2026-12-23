#[derive(Ser)]
struct RestingId(u64);
#[inline(never)]
pub fn time_in_force<S: serde::ser::SerializeStruct>(
    s: &mut S,
    key: &'static str,
    tif: Option<Tif>,
) -> Result<(), S::Error> {
    s.serialize_field(key, &tif)
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

impl Serialize for Tif {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_force(*self, s)
    }
}

#[inline(never)]
fn write_force<S: Serializer>(tif: Tif, s: S) -> Result<S::Ok, S::Error> {
    let name = match tif {
        Tif::Alo => "Alo",
        Tif::Ioc => "Ioc",
        Tif::Gtc => "Gtc",
        Tif::FrontendMarket => "FrontendMarket",
        Tif::LiquidationMarket => "LiquidationMarket",
    };
    s.serialize_unit_variant("Tif", tif as u32, name)
}
