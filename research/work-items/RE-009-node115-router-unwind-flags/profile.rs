#![forbid(unsafe_code)]
use global_constants::{AwsName, STATIC_CONFIG};
pub fn profile() -> AwsName {
    STATIC_CONFIG.aws_name
}
