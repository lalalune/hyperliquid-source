type Writer<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
#[used] static SMALL: fn(&u64, &'static mut Writer<'static>) -> serde_json::Result<()> = quantity::serialize;
#[used] static BIG: fn(&u128, &'static mut Writer<'static>) -> serde_json::Result<()> = wide::serialize;
#[used] static OPT: fn(&Option<u64>, &'static mut Writer<'static>) -> serde_json::Result<()> = optional::serialize;
