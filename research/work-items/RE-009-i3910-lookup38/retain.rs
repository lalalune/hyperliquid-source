
#[inline(never)]
pub fn invalid_length() -> fn(usize, &dyn serde::de::Expected) -> rmp_serde::decode::Error {
    <rmp_serde::decode::Error as serde::de::Error>::invalid_length
}
