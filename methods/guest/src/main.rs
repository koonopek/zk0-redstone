use redstone_core::{abi_encode, collect_valid_aggregates, RawPK, RedstonePackage};
use risc0_zkvm::guest::env;

fn main() {
    //TODO: add more PK
    let whitelist_signers_pk: [RawPK; 1] = [[
        4, 242, 58, 161, 153, 174, 218, 110, 85, 98, 142, 14, 200, 129, 148, 196, 119, 19, 186, 38,
        8, 152, 170, 228, 72, 63, 178, 241, 102, 199, 226, 155, 22, 100, 248, 23, 146, 32, 89, 115,
        99, 88, 222, 113, 189, 243, 116, 179, 53, 77, 181, 141, 21, 249, 40, 166, 250, 201, 209,
        246, 30, 40, 64, 25, 183,
    ]];

    let packages: Vec<Vec<RedstonePackage>> = env::read();

    let valid_results = collect_valid_aggregates(packages, &whitelist_signers_pk, 1);

    env::commit_slice(&abi_encode(valid_results)[..]);
}
