/// Messages that only namespace a nested `Request` and `Response`.
///
/// Nothing constructs the outer type, so each one needs `allow(dead_code)`.
/// The allow must stay this narrow: applied to every message, it hides the
/// generated types from dead-code analysis, and the compiler then reports the
/// conversion helpers called from their `From` impls as never used.
const RPC_NAMESPACES: [&str; 16] = [
    "ApplyResourceChange",
    "CallFunction",
    "ConfigureProvider",
    "GetFunctions",
    "GetMetadata",
    "GetProviderSchema",
    "ImportResourceState",
    "MoveResourceState",
    "PlanResourceChange",
    "ReadDataSource",
    "ReadResource",
    "StopProvider",
    "UpgradeResourceState",
    "ValidateDataResourceConfig",
    "ValidateProviderConfig",
    "ValidateResourceConfig",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = tonic_prost_build::configure()
        .protoc_arg("--experimental_allow_proto3_optional")
        .build_client(false);
    for rpc in RPC_NAMESPACES {
        config = config.message_attribute(format!(".tfplugin6.{rpc}"), "#[allow(dead_code)]");
    }
    config.compile_protos(
        &["proto/plugin.proto", "proto/tfplugin6.5.proto"],
        &["proto"],
    )?;
    Ok(())
}
