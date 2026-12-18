#[derive(Deserialize, Debug, Clone, Copy, Default)]
pub enum DisabledState {
    #[default]
    Na,
    UserDisabled,
    ValidatorDisabled,
    #[serde(rename = "m")]
    M,
}

// A single-field consumer makes the enum's JSON entry point observable.
#[derive(Deserialize, Debug)]
pub struct Hip3State {
    #[serde(default)]
    pub disabled_state: DisabledState,
}
