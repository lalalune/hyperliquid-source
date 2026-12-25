// p12 build device, not a claim about node types: further users, in the Clearinghouse module and so its codegen unit,
// of three rmp-serde Compound::serialize_field instances that Clearinghouse::serialize calls. In node 115 those
// instances take the key at run time (bool field; UsdcNtl field through &mut FallibleWriter) or keep the
// value behind a pointer (UsdcNtlScale through Vec<u8>), which they only do when the codegen unit holds other users of
// the same inline local copy. Included into oracle_hip3.rs.
#[derive(Ser)]
pub struct BoolCompany { pub a: u64, pub f1: bool, pub f2: bool, pub f3: bool, pub f4: bool, pub f5: bool, pub f6: bool }
#[derive(Ser)]
pub struct FeeCompany { pub a: u64, pub g1: UsdcNtl, pub g2: UsdcNtl, pub g3: UsdcNtl, pub g4: UsdcNtl, pub g5: UsdcNtl, pub g6: UsdcNtl }
#[derive(Ser)]
pub struct ScaleCompany { pub a: u64, #[serde(rename = "usdc_ntl_scale")] pub s1: UsdcNtlScale, #[serde(rename = "usdc_ntl_scale")] pub s2: UsdcNtlScale, #[serde(rename = "usdc_ntl_scale")] pub s3: UsdcNtlScale, #[serde(rename = "usdc_ntl_scale")] pub s4: UsdcNtlScale, #[serde(rename = "usdc_ntl_scale")] pub s5: UsdcNtlScale, #[serde(rename = "usdc_ntl_scale")] pub s6: UsdcNtlScale }
// Clearinghouse reached through rmp-serde serialize_newtype_struct, as 0x226cbc0 reaches it in 115.
#[derive(Ser)]
pub struct ChNewtype(pub Clearinghouse);
fn fw_only<T: Serialize>() {
    std::hint::black_box((|x: &T| rmp_serde::to_vec_named(x).map(|v| v.len())) as fn(&T) -> Result<usize, rmp_serde::encode::Error>);
}
fn vec_only<T: Serialize>() {
    std::hint::black_box((|x: &T| { let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map(); x.serialize(&mut s)?; Ok(s.into_inner().len()) }) as fn(&T) -> Result<usize, rmp_serde::encode::Error>);
}
pub fn p12_run() {
    crate::rmp_twice::<BoolCompany>();
    fw_only::<FeeCompany>();
    vec_only::<ScaleCompany>();
    crate::rmp_twice::<ChNewtype>();
}
