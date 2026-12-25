// The daily volumes of one user. Included into the module of the user records or, with `volmod`, a module of its own.
#[derive(Ser, Default, PartialEq)] pub struct AddCrossScaledVlm { #[serde(skip_serializing_if = "is_default")] pub a: ScaledVlm, #[serde(skip_serializing_if = "is_default")] pub c: ScaledVlm }
#[derive(Ser, Default, PartialEq)] pub struct DailyScaledVlms(pub L1Map<Date, AddCrossScaledVlm>);
