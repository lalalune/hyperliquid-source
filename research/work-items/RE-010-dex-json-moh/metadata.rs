impl Serialize for DexMetadata {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStructVariant;
        match self {
            Self::Main {
                asset_to_recent_oi,
                override_max_oi_per_second,
                reset_recent_oi_bucket_guard,
                assets_at_open_interest_cap,
            } => {
                let mut st = s.serialize_struct_variant("DexMetadata", 0, "Main", 4)?;
                st.serialize_field("asset_to_recent_oi", asset_to_recent_oi)?;
                st.serialize_field("override_max_oi_per_second", override_max_oi_per_second)?;
                st.serialize_field("reset_recent_oi_bucket_guard", reset_recent_oi_bucket_guard)?;
                st.serialize_field("assets_at_open_interest_cap", assets_at_open_interest_cap)?;
                st
            }
            Self::Hip3 {
                limits,
                schema,
                state,
                hip3_backstop_liquidator_state: b,
                ss,
                df,
            } => {
                let count = 3 + (!b.is_empty()) as usize + ss_count(ss) + (!df.is_empty()) as usize;
                let mut st = s.serialize_struct_variant("DexMetadata", 1, "Hip3", count)?;
                st.serialize_field("limits", limits)?;
                st.serialize_field("schema", schema)?;
                st.serialize_field("state", state)?;
                if !b.is_empty() {
                    st.serialize_field("hip3_backstop_liquidator_state", b)?;
                }
                if ss.is_some() {
                    st.serialize_field("ss", ss)?;
                }
                if !df.is_empty() {
                    st.serialize_field("df", df)?;
                }
                st
            }
        }
        .end()
    }
}

#[inline(never)]
fn ss_count(v: &Option<Hip3StarState>) -> usize {
    v.is_some() as usize
}
