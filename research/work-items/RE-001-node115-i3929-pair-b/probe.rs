// Compile to an object only. Serde derives both name and range descriptors.
#![forbid(unsafe_code)]
use global_constants::Chain;
use serde::__private229::de::{Content, ContentDeserializer};
use serde::{de::value::Error, Deserialize};

pub fn decode(input: Content<'_>) -> Result<Chain, Error> {
    Chain::deserialize(ContentDeserializer::new(input))
}
