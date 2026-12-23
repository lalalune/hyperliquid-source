// MIT. Apply only to OrderWireSerde.c. The inner serializer supplies fixed hex.
fn order_c<S: serde::Serializer>(id: &Option<Cloid>, out: S) -> Result<S::Ok, S::Error> {
    #[derive(serde::Serialize)]
    #[serde(rename = "Cloid")]
    struct Named<'a>(&'a Cloid);

    id.as_ref().map(Named).serialize(out)
}
