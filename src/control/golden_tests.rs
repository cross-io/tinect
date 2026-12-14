//! Golden wire vectors for the control plane.
//!
//! Every vector was produced by the original string-based codecs from fixed
//! keys. Ed25519 signing is deterministic, so a change to any encoding or to
//! any signature transcript changes these bytes. The trailing signature of
//! each signed frame is also verified against an explicitly pinned
//! transcript, so a transcript change cannot hide behind a matching codec.

use super::*;
use crate::{fec::FecReport, identity::NodeId, test_support::unhex, topology::LinkMetric};
use ed25519_dalek::{Signature, SigningKey, Verifier};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(key: &SigningKey) -> NodeId {
    NodeId::of(&key.verifying_key())
}

fn circuit_id() -> CircuitId {
    CircuitId(core::array::from_fn(|index| index as u8 + 0xa0))
}

/// Asserts that `message` encodes to `golden`, that the golden frame decodes
/// and re-encodes byte-identically, and that every truncated or extended body
/// is rejected without panicking. For signed frames, the trailing 64-byte
/// signature must verify over exactly `transcript`.
fn assert_golden(message: &ControlMessage, golden: &str, signed: Option<(&SigningKey, &str)>) {
    let golden = unhex(golden);
    assert_eq!(message.encode().unwrap(), golden);
    assert_eq!(
        ControlMessage::decode(&golden).unwrap().encode().unwrap(),
        golden
    );
    let (kind, body) = wire::decode_message(&golden).unwrap();
    for length in 0..body.len() {
        let truncated = wire::encode_message(kind, body[..length].to_vec()).unwrap();
        assert!(ControlMessage::decode(&truncated).is_err());
    }
    let extended = wire::encode_message(kind, [body, &[0]].concat()).unwrap();
    assert!(ControlMessage::decode(&extended).is_err());
    if let Some((signer, transcript)) = signed {
        let signature = Signature::from_slice(&golden[golden.len() - 64..]).unwrap();
        signer
            .verifying_key()
            .verify(&unhex(transcript), &signature)
            .unwrap();
    }
}

const SIGNER_PUBLIC_KEY: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
const CIRCUIT_ID: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

#[test]
fn signed_circuit_lifecycle_messages_are_pinned() {
    let signer = key(1);
    let id = circuit_id();
    let cases = [
        (
            ControlMessage::open_ack(&signer, id),
            "110070a0a1a2a3a4a5a6a7a8a9aaabacadaeaf8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5cfdb79c774294519295063992863fa1101bdc4826dcf1bac2847de92adf4d71b22d8cd715c2dcc3454b0d2c7edee1397ac7d1c624f981441d5817f0dc151efa07",
            // OpenAck signs the OpenReject result layout with retryable=0 and
            // reason=0 even though neither field is on its wire.
            format!("11{CIRCUIT_ID}000000{SIGNER_PUBLIC_KEY}"),
        ),
        (
            ControlMessage::open_reject(&signer, id, true, 0x0102),
            "120073a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0101028a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5cd73238c2e668b295b336dcd1e5409e7dfa6ff2fd6dd099af1891c7cc1bb8fc4f76eef617aec06815f4a9807e00bc4553b65969e7c9df65c1bb32942d3b0d4e07",
            format!("12{CIRCUIT_ID}010102{SIGNER_PUBLIC_KEY}"),
        ),
        (
            ControlMessage::circuit_close(&signer, id, 0x0102_0304_0506_0708, 9),
            "15007aa0a1a2a3a4a5a6a7a8a9aaabacadaeaf010203040506070800098a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c4e87374eada6b76028be1b596f05de8784b7f8e1e5e4a84ae9c0002ba5354e927ac49ebb2dd14cb175a76dea57e04d5e943a515abb728234a2309263e6c8d202",
            format!("15{CIRCUIT_ID}01020304050607080009{SIGNER_PUBLIC_KEY}"),
        ),
        (
            ControlMessage::circuit_renew(&signer, id, 5),
            "160078a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00000000000000058a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c115a57366372e11e6c1e4fb027a89d9c7f8bf263c7d02f5d1b5637ddf35801be7b79208fc7a324404bbe89728ba3d0855f2e9580b648bdb5bc241332124e420c",
            format!("16{CIRCUIT_ID}0000000000000005{SIGNER_PUBLIC_KEY}"),
        ),
        (
            ControlMessage::circuit_renew_ack(&signer, id, 5),
            "170078a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00000000000000058a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5cdec83e89ef106a58117441c5982d0195184062d4b6e376bf901fd67f35fc17d9b35b5e49e6843b199fe5c87fb66b60532fe1774c71a246bda2dfa3ffb4546f0d",
            format!("17{CIRCUIT_ID}0000000000000005{SIGNER_PUBLIC_KEY}"),
        ),
        (
            ControlMessage::circuit_broken(&signer, id, 2),
            "180072a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00028a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c2a49d2a9e2cd78dc0857668837f7576da916d45c9c5a9685e70088a6a2aec0bcfa2819c3904a7bee3ba09e78135fb0ef36ab1053c10fba7100f3fd1fab4dc401",
            format!("18{CIRCUIT_ID}0002{SIGNER_PUBLIC_KEY}"),
        ),
    ];
    for (message, golden, transcript) in &cases {
        assert_golden(message, golden, Some((&signer, transcript)));
    }
}

#[test]
fn unsigned_control_messages_are_pinned() {
    let cases = [
        (ControlMessage::Ping, "130000"),
        (ControlMessage::Pong, "140000"),
        (
            ControlMessage::TopologySyncAck {
                sync_id: 0x1122_3344_5566_7788,
            },
            "1a00081122334455667788",
        ),
        (
            ControlMessage::TopologySyncRequest { reason: 8 },
            "1b00020008",
        ),
        (
            ControlMessage::FecReport(FecReport {
                report_id: 3,
                samples: 128,
                loss_ppm: 25_000,
                burst_milli: 1_500,
            }),
            "1d0012000000000000000300000080000061a805dc",
        ),
        (
            ControlMessage::TopologySync {
                mode: TopologySyncMode::Delta,
                sync_id: 10,
                chunk_index: 0,
                chunk_count: 1,
                advertisements: Vec::new(),
            },
            "19000f01000000000000000a000000010000",
        ),
    ];
    for (message, golden) in &cases {
        assert_golden(message, golden, None);
    }
}

#[test]
fn open_request_is_pinned() {
    let source = key(1);
    let relay = key(2);
    let exit = key(3);
    let open = OpenRequest::new(
        id(&source),
        &source,
        id(&exit),
        vec![id(&source), id(&relay), id(&exit)],
        circuit_id(),
        [0x5a; 32],
    );
    let path = "34750f98bd59fcfc946da45aaabe933b6a3803d5f059902a1c6dafbc9ba47292b62e867fa2f33afe62d5d6b1642e1621";
    assert_golden(
        &ControlMessage::Open(open),
        "1000c310a0a1a2a3a4a5a6a7a8a9aaabacadaeaf5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c000334750f98bd59fcfc946da45aaabe933b6a3803d5f059902a1c6dafbc9ba47292b62e867fa2f33afe62d5d6b1642e16210ea2087ca166f1b8bf1665e89c8562f94c38d3fd5a423b29e611190236111001d7274c2370ba9c373f2c10993ed073ecc5b75358898abacc910ce93e55ba3304",
        Some((
            &source,
            &format!(
                "10{CIRCUIT_ID}{}{SIGNER_PUBLIC_KEY}0003{path}",
                "5a".repeat(32)
            ),
        )),
    );
}

#[test]
fn topology_snapshot_and_link_state_advertisement_are_pinned() {
    let origin = key(2);
    let advertisement = LinkStateAdvertisement::new(
        id(&origin),
        &origin,
        7,
        1_000,
        vec![
            LinkMetric {
                node: id(&key(3)),
                cost: 4,
                inner_mtu: 1_400,
            },
            LinkMetric {
                node: id(&key(1)),
                cost: 1,
                inner_mtu: 1_280,
            },
        ],
    );
    let snapshot = ControlMessage::TopologySync {
        mode: TopologySyncMode::Snapshot,
        sync_id: 9,
        chunk_index: 1,
        chunk_count: 2,
        advertisements: vec![advertisement],
    };
    let transcript = concat!(
        "6a3803d5f059902a1c6dafbc9ba47292",
        "0000000000000007",
        "00000000000003e8",
        "0002",
        "b62e867fa2f33afe62d5d6b1642e1621",
        "00000004",
        "0578",
        "34750f98bd59fcfc946da45aaabe933b",
        "00000001",
        "0500",
        "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394",
    );
    assert_golden(
        &snapshot,
        "1900bd0000000000000000090001000200016a3803d5f059902a1c6dafbc9ba47292000000000000000700000000000003e80002b62e867fa2f33afe62d5d6b1642e162100000004057834750f98bd59fcfc946da45aaabe933b0000000105008139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394f8f6a62d6c864465bb2fcd7263ef06fcca817aab473c5f713fdee33e0ba060e20435182b2fd381318c2d84071b80f9d112c56b9b2a9335440cabc3bbcc1fab09",
        Some((&origin, transcript)),
    );
}
