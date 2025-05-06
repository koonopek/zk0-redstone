// let's assume only packages with one dataPoint

use alloy_primitives::U256 as SolU256;
use crypto_bigint::{CheckedAdd, Encoding, U256};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

use alloy_sol_types::{sol, SolValue};

#[derive(Debug)]
pub enum RedstoneError {
    InvalidSignature,
    SeralizationError,
    InvalidVValue(u8),
    OnlySignelDataPointSupported,
    EmptyRedstonePackagesList,
    AllPackagesMustHaveSameFeedId,
    AllPackagesMustHaveSameTimestamp,
    OverflowOrUnderflow,
    Other,
    NotEnoughSigners,
}

#[derive(Serialize, Deserialize, Debug)]
struct PackageSignature {
    r: [u8; 32],
    s: [u8; 32],
    // 0 or 1
    v: u8,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct RedstonePackage {
    feed_id: [u8; 32],
    value: [u8; 32],
    timestamp: u64,
    signature: PackageSignature,
}

sol! {
    struct ResultPerFeed {
        bytes32 id;
        uint256 value;
        uint64 timestamp;
    }
}

pub type RawPK = [u8; 65];

pub fn collect_valid_aggregates<const SIGNERS_LEN: usize>(
    redstone_packages: Vec<Vec<RedstonePackage>>,
    whitelist_signers_pk: &[RawPK; SIGNERS_LEN],
    minimal_signers_count: usize,
) -> Vec<ResultPerFeed> {
    redstone_packages
        .into_iter()
        .filter_map(|packages_per_feed| {
            verify_and_calculate_median(
                packages_per_feed,
                whitelist_signers_pk,
                minimal_signers_count,
            )
            .ok()
        })
        .collect()
}

pub fn abi_encode(results: Vec<ResultPerFeed>) -> Vec<u8> {
    results.abi_encode()
}

// verify that every feed_id is equal
// verify that each timestamp is equal
// verify signature
// verify that each PK occurs only once
// verify that PK in whitelist
// pick median
// whitelist_signer_pk CAN'T contain duplciates
pub fn verify_and_calculate_median<const SIGNERS_LEN: usize>(
    redstone_packages: Vec<RedstonePackage>,
    whitelist_signers_pk: &[RawPK; SIGNERS_LEN],
    minimal_signers_count: usize,
) -> Result<ResultPerFeed, RedstoneError> {
    if redstone_packages.len() == 0 {
        return Err(RedstoneError::EmptyRedstonePackagesList);
    }
    let first_feed_id = redstone_packages[0].feed_id;
    let first_timestamp = redstone_packages[0].timestamp;

    for p in redstone_packages.iter() {
        if p.feed_id != first_feed_id {
            return Err(RedstoneError::AllPackagesMustHaveSameFeedId);
        }
        if p.timestamp != first_timestamp {
            return Err(RedstoneError::AllPackagesMustHaveSameTimestamp);
        }
    }

    // TODO: we could use bitmap here
    let mut seen = [false; SIGNERS_LEN];

    let redstone_packages_from_valid_signers: Vec<_> = redstone_packages
        .iter()
        .filter(|p| {
            let pk_extraction_result = p.verify();
            match pk_extraction_result {
                // TODO: we could sort on client side and use binary search
                Ok(extracted_pk) => {
                    match whitelist_signers_pk
                        .iter()
                        .position(|&x| x.eq(&extracted_pk))
                    {
                        Some(signer_index) => {
                            if seen[signer_index] {
                                false
                            } else {
                                seen[signer_index] = true;
                                true
                            }
                        }
                        None => false,
                    }
                }
                Err(_) => return false,
            }
        })
        .collect();

    if redstone_packages_from_valid_signers.len() < minimal_signers_count {
        return Err(RedstoneError::NotEnoughSigners);
    }

    let mut values = redstone_packages_from_valid_signers
        .iter()
        .map(|p| U256::from_be_slice(&p.value))
        .collect::<Vec<_>>();

    let median_value = median(&mut values)?;

    let median_value_casted = SolU256::from_be_bytes(median_value.to_be_bytes());

    Ok(ResultPerFeed {
        id: first_feed_id.into(),
        timestamp: first_timestamp.into(),
        value: median_value_casted,
    })
}

fn median(values: &mut Vec<U256>) -> Result<U256, RedstoneError> {
    // sort in place by converting the constant-time comparison
    values.sort_unstable_by(|a, b| a.cmp(b));

    let n = values.len();
    let mid = n / 2;

    if n % 2 == 1 {
        Ok(values[mid])
    } else {
        let a = values[mid - 1];
        let b = values[mid];

        match a.checked_add(&b).into_option() {
            Some(after_add) => match after_add.checked_div(&U256::from_u8(2)).into_option() {
                Some(after_div) => Ok(after_div),
                None => Err(RedstoneError::OverflowOrUnderflow),
            },
            None => Err(RedstoneError::OverflowOrUnderflow),
        }
    }
}
impl RedstonePackage {
    pub fn new(
        feed_id: [u8; 32],
        value: [u8; 32],
        timestamp: u64,
        signature: [u8; 65],
    ) -> Result<RedstonePackage, RedstoneError> {
        let mut r = [0u8; 32];
        r.copy_from_slice(&signature[..32]);
        let mut s = [0u8; 32];
        s.copy_from_slice(&signature[32..64]);
        let v = match signature[64] {
            0 => 0,
            1 => 1,
            27 => 0,
            28 => 1,
            invalid => return Err(RedstoneError::InvalidVValue(invalid)),
        };

        Ok(RedstonePackage {
            feed_id,
            value,
            timestamp,
            signature: PackageSignature { r, s, v },
        })
    }

    // TODO: is it possible to not use vecu8 here
    pub fn verify(&self) -> Result<RawPK, RedstoneError> {
        let hash = self.get_signable_hash()?;
        let recovery_id =
            RecoveryId::from_byte(self.signature.v).ok_or(RedstoneError::InvalidSignature)?;

        // allocate your 64-byte buffer
        let mut concat_sig_bytes = [0u8; 64];

        // copy the first 32 bytes (r) into bytes[0..32]
        concat_sig_bytes[..32].copy_from_slice(&self.signature.r);

        // copy the second 32 bytes (s) into bytes[32..64]
        concat_sig_bytes[32..].copy_from_slice(&self.signature.s);

        let sig = Signature::from_slice(&concat_sig_bytes[..])
            .map_err(|_x| RedstoneError::InvalidSignature)?;

        let recoverd_pk = VerifyingKey::recover_from_prehash(&hash, &sig, recovery_id)
            .map_err(|_x| RedstoneError::InvalidSignature)?;

        let encoded_pk = recoverd_pk.to_encoded_point(/* compress = */ false);

        let mut raw_pk: RawPK = [0u8; 65];

        let mut i = 0;
        for b in encoded_pk.as_bytes() {
            raw_pk[i] = *b;
            i += 1;
        }

        Ok(raw_pk)
    }

    fn get_signable_hash(&self) -> Result<[u8; 32], RedstoneError> {
        let serialized_data_package = self.seralize_data_package()?;
        let mut hash = [0u8; 32];
        let mut hasher = Keccak::v256();
        hasher.update(&serialized_data_package);
        hasher.finalize(&mut hash);

        Ok(hash)
    }

    fn seralize_data_package(&self) -> Result<[u8; 77], RedstoneError> {
        // 32 + 32 + 6 + 4 +3 => 77 bites
        let mut serialized = [0u8; 77];
        // check max calue < 2^6
        let seralized_timestamp: [u8; 6] = self.timestamp.to_be_bytes()[2..].try_into().unwrap();
        // check max calue < 2^4
        let byte_size: [u8; 4] = (32u32).to_be_bytes();
        // check max calue < 2^3
        let data_points_count: [u8; 3] = (1u32).to_be_bytes()[1..].try_into().unwrap();
        let mut offset = 0;
        for f in self.feed_id {
            serialized[offset] = f;
            offset += 1;
        }
        for v in self.value {
            serialized[offset] = v;
            offset += 1;
        }
        for t in seralized_timestamp {
            serialized[offset] = t;
            offset += 1;
        }
        for bs in byte_size {
            serialized[offset] = bs;
            offset += 1;
        }
        for dc in data_points_count {
            serialized[offset] = dc;
            offset += 1;
        }

        if offset != 77 {
            return Err(RedstoneError::SeralizationError);
        }
        Ok(serialized)
    }
}

pub mod helpers {
    use alloy_primitives::map::HashMap;
    use base64::{engine::general_purpose, Engine};
    use serde::Deserialize;

    use crate::{RedstoneError, RedstonePackage};

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct DataPoint {
        pub data_feed_id: String,
        pub value: f64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct GatewayDataPackage {
        pub data_points: Vec<DataPoint>,
        pub timestamp_milliseconds: u64,
        pub signature: String,
    }

    type GatewayResponse = HashMap<String, Vec<GatewayDataPackage>>;

    // TODO: improve error hanlding
    pub fn parse_gateway_payload(
        bytes: Vec<u8>,
        required_feed_ids: Vec<String>,
    ) -> Vec<Vec<RedstonePackage>> {
        let response = serde_json::from_slice::<GatewayResponse>(bytes.as_slice()).unwrap();

        let only_required_feeds = response
            .into_iter()
            .filter(|(feed_id, _packages)| required_feed_ids.contains(feed_id))
            .map(|(_feed_id, packages)| {
                packages
                    .into_iter()
                    .map(|package| {
                        from_gateway_payload(package).expect("failed to parse gateway payload")
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();

        return only_required_feeds;
    }

    pub fn from_gateway_payload(
        payload: GatewayDataPackage,
    ) -> Result<RedstonePackage, RedstoneError> {
        // TODO: it would be better to get data directly from hexed format less error prone

        if payload.data_points.len() != 1 {
            return Err(RedstoneError::OnlySignelDataPointSupported);
        }

        let decoded_sig = general_purpose::STANDARD
            .decode(payload.signature)
            .map_err(|_x| RedstoneError::InvalidSignature)?;

        if decoded_sig.len() != 65 {
            return Err(RedstoneError::InvalidSignature);
        }

        let mut signature = [0u8; 65];
        signature.copy_from_slice(&decoded_sig);

        RedstonePackage::new(
            str_to_padded32(&payload.data_points[0].data_feed_id),
            int_to_bytes32(payload.data_points[0].value),
            payload.timestamp_milliseconds,
            signature,
        )
    }

    pub fn str_to_padded32(s: &str) -> [u8; 32] {
        let mut buf = [0u8; 32];
        let bytes = s.as_bytes();
        let len = bytes.len().min(32);
        buf[..len].copy_from_slice(&bytes[..len]);
        buf
    }

    pub fn int_to_bytes32(value: f64) -> [u8; 32] {
        // 1e8 as f64 won’t cast to u64, so write it out:
        let scaled_value = value * 1e8;

        let mut buf = [0u8; 32];
        let value_int = scaled_value.trunc() as u128;

        let value_bytes = value_int.to_be_bytes(); // [u8; 8]

        // copy the 8 value-bytes into the rightmost 8 bytes of our 32-byte buffer
        buf[32 - value_bytes.len()..].copy_from_slice(&value_bytes);

        buf
    }
}

#[cfg(test)]
mod tests {

    use alloy_primitives::hex::ToHexExt;
    use alloy_sol_types::SolValue;
    use helpers::*;

    // Bring the outer scope into this module
    use super::*;

    #[test]
    fn test_seralization() {
        let p = RedstonePackage {
            feed_id: str_to_padded32("BTC"),
            value: int_to_bytes32(100.0),
            timestamp: 1745741161678,
            signature: PackageSignature {
                r: [0u8; 32],
                s: [0u8; 32],
                v: 0u8,
            },
        };
        assert_eq!(
            p.seralize_data_package().unwrap(),
            [
                66, 84, 67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 2, 84, 11, 228, 0, 1, 150, 118, 72, 36, 206, 0, 0, 0, 32, 0, 0, 1
            ]
        );
    }

    #[test]
    fn test_hashing() {
        let p = RedstonePackage {
            feed_id: str_to_padded32("BTC"),
            value: int_to_bytes32(100.0),
            timestamp: 1745741161678,
            signature: PackageSignature {
                r: [0u8; 32],
                s: [0u8; 32],
                v: 0u8,
            },
        };

        let hash = p.get_signable_hash().unwrap();

        assert_eq!(
            hash,
            [
                236, 218, 29, 200, 156, 75, 235, 79, 225, 249, 51, 181, 249, 224, 17, 204, 183, 30,
                106, 101, 224, 73, 30, 185, 67, 33, 151, 84, 25, 46, 73, 241
            ]
        );
    }

    #[test]
    fn test_signature() {
        let mut r = [0u8; 32];
        hex::decode_to_slice(
            "dee130613864cde75d2f9e0026f5579455c0bfe1fc24174458471b709b4a1fa9",
            &mut r,
        )
        .unwrap();

        let mut s = [0u8; 32];
        hex::decode_to_slice(
            "0470fefa49dd385aa66535260e7ff8815d70be1a9c9238d2e4060689448b163e",
            &mut s,
        )
        .unwrap();

        let p = RedstonePackage {
            feed_id: str_to_padded32("BTC"),
            value: int_to_bytes32(100.0),
            timestamp: 1745741161678,
            signature: PackageSignature { r, s, v: 0u8 },
        };
        let pk = p.verify().unwrap();
        assert_eq!(
            pk,
            [
                4, 212, 184, 235, 171, 255, 86, 30, 101, 101, 51, 120, 205, 80, 72, 234, 59, 146,
                124, 146, 220, 36, 68, 123, 150, 133, 14, 248, 30, 71, 236, 151, 6, 134, 99, 89,
                55, 135, 119, 91, 126, 97, 202, 193, 15, 119, 32, 113, 127, 171, 131, 175, 52, 242,
                170, 67, 154, 151, 55, 145, 165, 112, 172, 210, 145
            ]
        );
    }

    #[test]
    fn verify_real_example() {
        let r = from_gateway_payload(GatewayDataPackage {
            data_points: vec![DataPoint{data_feed_id: String::from("BTC"), value: 94032.875888}],
            timestamp_milliseconds: 1745751980000,
            signature: String::from("sQr0i1Nv00vIc68Wdj1bSaAVAymurxn8EyZ4PCEeUV5qiTwmWTVhmlmGD1X2PcNw9ErDa0AX12cyTOYLf3fVURw="),
          }
          ).unwrap();

        let pk = r.verify().unwrap();

        let expected: RawPK = [
            4, 242, 58, 161, 153, 174, 218, 110, 85, 98, 142, 14, 200, 129, 148, 196, 119, 19, 186,
            38, 8, 152, 170, 228, 72, 63, 178, 241, 102, 199, 226, 155, 22, 100, 248, 23, 146, 32,
            89, 115, 99, 88, 222, 113, 189, 243, 116, 179, 53, 77, 181, 141, 21, 249, 40, 166, 250,
            201, 209, 246, 30, 40, 64, 25, 183,
        ];

        assert_eq!(pk, expected);
    }

    #[test]
    fn median_with_single_valid_package() {
        let valid_package = from_gateway_payload(GatewayDataPackage {
            data_points: vec![DataPoint{data_feed_id: String::from("BTC"), value: 94032.875888}],
            timestamp_milliseconds: 1745751980000,
            signature: String::from("sQr0i1Nv00vIc68Wdj1bSaAVAymurxn8EyZ4PCEeUV5qiTwmWTVhmlmGD1X2PcNw9ErDa0AX12cyTOYLf3fVURw="),
          }
          ).unwrap();

        let packages = vec![valid_package];
        let whitelist_signers_pk: [RawPK; 1] = [[
            4, 242, 58, 161, 153, 174, 218, 110, 85, 98, 142, 14, 200, 129, 148, 196, 119, 19, 186,
            38, 8, 152, 170, 228, 72, 63, 178, 241, 102, 199, 226, 155, 22, 100, 248, 23, 146, 32,
            89, 115, 99, 88, 222, 113, 189, 243, 116, 179, 53, 77, 181, 141, 21, 249, 40, 166, 250,
            201, 209, 246, 30, 40, 64, 25, 183,
        ]];
        let minimal_signers_count = 1;

        let result =
            verify_and_calculate_median(packages, &whitelist_signers_pk, minimal_signers_count)
                .unwrap();

        assert_eq!(
            result.id.encode_hex(),
            "4254430000000000000000000000000000000000000000000000000000000000"
        );

        assert_eq!(
            hex::encode(result.value.abi_encode()),
            "0000000000000000000000000000000000000000000000000000088d5f9dcfc0"
        );

        assert_eq!(result.timestamp, 1745751980000);
    }

    #[test]
    fn median_with_one_valid_one_invalid_package() {
        let valid_package = from_gateway_payload(GatewayDataPackage {
            data_points: vec![DataPoint{data_feed_id: String::from("BTC"), value: 94032.875888}],
            timestamp_milliseconds: 1745751980000,
            signature: String::from("sQr0i1Nv00vIc68Wdj1bSaAVAymurxn8EyZ4PCEeUV5qiTwmWTVhmlmGD1X2PcNw9ErDa0AX12cyTOYLf3fVURw="),
          }
          ).unwrap();

        let invalid_package = from_gateway_payload(GatewayDataPackage {
            data_points: vec![DataPoint{data_feed_id: String::from("BTC"), value: 100.0}],
            timestamp_milliseconds: 1745751980000,
            signature: String::from("sQr0i1Nv00vIc68Wdj1bSaAVAymurxn8EyZ4PCEeUV5qiTwmWTVhmlmGD1X2PcNw9ErDa0AX12cyTOYLf3fVURw="),
          }
          ).unwrap();

        let packages = vec![valid_package, invalid_package];
        let whitelist_signers_pk: [RawPK; 1] = [[
            4, 242, 58, 161, 153, 174, 218, 110, 85, 98, 142, 14, 200, 129, 148, 196, 119, 19, 186,
            38, 8, 152, 170, 228, 72, 63, 178, 241, 102, 199, 226, 155, 22, 100, 248, 23, 146, 32,
            89, 115, 99, 88, 222, 113, 189, 243, 116, 179, 53, 77, 181, 141, 21, 249, 40, 166, 250,
            201, 209, 246, 30, 40, 64, 25, 183,
        ]];
        let minimal_signers_count = 1;

        let result =
            verify_and_calculate_median(packages, &whitelist_signers_pk, minimal_signers_count)
                .unwrap();

        assert_eq!(
            result.id.encode_hex(),
            "4254430000000000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(
            hex::encode(result.value.abi_encode()),
            "0000000000000000000000000000000000000000000000000000088d5f9dcfc0"
        );
        assert_eq!(result.timestamp, 1745751980000);
    }

    #[test]
    fn many_median_with_one_valid_one_invalid_package() {
        let valid_package = from_gateway_payload(GatewayDataPackage {
            data_points: vec![DataPoint{data_feed_id: String::from("BTC"), value: 94032.875888}],
            timestamp_milliseconds: 1745751980000,
            signature: String::from("sQr0i1Nv00vIc68Wdj1bSaAVAymurxn8EyZ4PCEeUV5qiTwmWTVhmlmGD1X2PcNw9ErDa0AX12cyTOYLf3fVURw="),
          }
          ).unwrap();
        let invalid_package = from_gateway_payload(GatewayDataPackage {
            data_points: vec![DataPoint{data_feed_id: String::from("BTC"), value: 100.0}],
            timestamp_milliseconds: 1745751980000,
            signature: String::from("sQr0i1Nv00vIc68Wdj1bSaAVAymurxn8EyZ4PCEeUV5qiTwmWTVhmlmGD1X2PcNw9ErDa0AX12cyTOYLf3fVURw="),
          }
          ).unwrap();

        let packages = vec![vec![valid_package], vec![invalid_package]];
        let whitelist_signers_pk: [RawPK; 1] = [[
            4, 242, 58, 161, 153, 174, 218, 110, 85, 98, 142, 14, 200, 129, 148, 196, 119, 19, 186,
            38, 8, 152, 170, 228, 72, 63, 178, 241, 102, 199, 226, 155, 22, 100, 248, 23, 146, 32,
            89, 115, 99, 88, 222, 113, 189, 243, 116, 179, 53, 77, 181, 141, 21, 249, 40, 166, 250,
            201, 209, 246, 30, 40, 64, 25, 183,
        ]];
        let minimal_signers_count = 1;

        let result =
            collect_valid_aggregates(packages, &whitelist_signers_pk, minimal_signers_count);

        assert_eq!(result.len(), 1);
    }
}
