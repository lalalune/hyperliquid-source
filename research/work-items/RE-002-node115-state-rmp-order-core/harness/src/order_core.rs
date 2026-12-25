#[derive(Ser, PartialEq, Clone)] #[serde(bound = "")] pub struct OrderCore<M: Market> {
    #[serde(rename = "t", skip_serializing_if = "is_default")] pub timestamp: u64, #[serde(rename = "S", skip_serializing_if = "is_default")] pub sz: Option<M::Sz>, #[serde(rename = "r", skip_serializing_if = "is_default")] pub reduce_only: bool,
    #[serde(rename = "R", skip_serializing_if = "is_default")] pub relationships: Relationships, #[serde(rename = "d", skip_serializing_if = "is_default")] pub description: OrderDescription,
    #[serde(rename = "c", skip_serializing_if = "is_default")] pub cloid: Option<exch::Cloid>, #[serde(rename = "b", skip_serializing_if = "is_default")] pub builder: Option<records::OrderBuilderInfo>,
    #[serde(rename = "s")] pub side: Side, #[serde(rename = "l")] pub limit_px: M::Px,
}
