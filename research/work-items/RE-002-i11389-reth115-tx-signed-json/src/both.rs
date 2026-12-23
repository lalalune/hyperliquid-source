use serde::{de::DeserializeOwned, Serialize};
pub trait Both: Serialize + DeserializeOwned {}
impl<T: Serialize + DeserializeOwned> Both for T {}
