//! Golden wire vectors for the authenticated Link handshake.
//!
//! The vectors were produced by the original string-based Hello/HelloAck
//! codecs from a fixed key and nonce. The trailing signature of every frame
//! is verified against an explicitly pinned transcript: HelloAck is bound to
//! the Hello nonce even though the nonce is not on its wire.

use super::*;
use crate::test_support::unhex;
use ed25519_dalek::{Signature, SigningKey, Verifier};

const NODE_ID: &str = "c5b940ed3f65c391965de8295fc5d25f";
const PUBLIC_KEY: &str = "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c";
const HELLO_RECEIVE_ID: u32 = 0x0a0b_0c0d;
const ACK_RECEIVE_ID: u32 = 0x0102_0304;
const NONCE: [u8; 32] = [0x6e; 32];

fn key() -> SigningKey {
    SigningKey::from_bytes(&[4; 32])
}

fn hello(repair_rate: Option<u16>) -> Vec<u8> {
    let key = key();
    let identity = NodeId::of(&key.verifying_key());
    let public_key = encode_public(&key.verifying_key());
    Hello {
        signature: sign_hello_with_rate(
            &key,
            &identity,
            &public_key,
            &NONCE,
            HELLO_RECEIVE_ID,
            CAP_RELIABLE_TOPOLOGY_STREAM,
            repair_rate,
        ),
        identity,
        public_key,
        nonce: STANDARD_NO_PAD.encode(NONCE),
        sender_receive_id: HELLO_RECEIVE_ID,
        capabilities: CAP_RELIABLE_TOPOLOGY_STREAM,
        repair_rate,
    }
    .encode()
    .unwrap()
}

fn ack(repair_rate: Option<u16>) -> Vec<u8> {
    let key = key();
    let identity = NodeId::of(&key.verifying_key());
    let public_key = encode_public(&key.verifying_key());
    Ack {
        signature: sign_ack_with_rate(
            &key,
            &identity,
            &public_key,
            &NONCE,
            ACK_RECEIVE_ID,
            CAP_RELIABLE_TOPOLOGY_STREAM,
            repair_rate,
        ),
        identity,
        public_key,
        sender_receive_id: ACK_RECEIVE_ID,
        capabilities: CAP_RELIABLE_TOPOLOGY_STREAM,
        repair_rate,
    }
    .encode()
    .unwrap()
}

/// Asserts the exact frame, that the golden frame decodes and re-encodes
/// byte-identically, and that its trailing signature covers exactly
/// `transcript`.
fn assert_golden(frame: Vec<u8>, golden: &str, transcript: &str) {
    let golden = unhex(golden);
    assert_eq!(frame, golden);
    let reencoded = match golden[0] {
        1 => Hello::decode(&golden).unwrap().encode().unwrap(),
        _ => Ack::decode(&golden).unwrap().encode().unwrap(),
    };
    assert_eq!(reencoded, golden);
    let signature = Signature::from_slice(&golden[golden.len() - 64..]).unwrap();
    key()
        .verifying_key()
        .verify(&unhex(transcript), &signature)
        .unwrap();
}

#[test]
fn hello_frames_are_pinned() {
    let nonce = "6e".repeat(32);
    assert_golden(
        hello(None),
        "010098c5b940ed3f65c391965de8295fc5d25fca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e0a0b0c0d000000014620d36f81ec481d79e0789f47cec689939c049f1d32f1ad35223800c404038684b12df4b515ce712486192d530f5fa26ff01a3b72f7e8b52d4ba0208b9e8b00",
        &format!("{NODE_ID}{PUBLIC_KEY}{nonce}0a0b0c0d00000001"),
    );
    assert_golden(
        hello(Some(250)),
        "01009ac5b940ed3f65c391965de8295fc5d25fca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e0a0b0c0d0000000100faae561dbb58a930e905008f9de3021ba55f745c67ecb4bc023c2bafd9227235b433aaad3bc37cbd009b6ef5f775131b2fe3e654a9a340a347ceb0d120478c1702",
        &format!("{NODE_ID}{PUBLIC_KEY}{nonce}0a0b0c0d0000000100fa"),
    );
}

#[test]
fn hello_ack_frames_are_pinned_and_bound_to_the_hello_nonce() {
    let nonce = "6e".repeat(32);
    assert_golden(
        ack(None),
        "020078c5b940ed3f65c391965de8295fc5d25fca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c0102030400000001614fe8d5687a6a4a0f76c0591d4fcc48dfc82e9832a80fcda51f10c3be510e5c0b997ff437ff163d632f16b077295930c6a3c8c06fe5d1302fa0b40eca9cce0a",
        &format!("{NODE_ID}{PUBLIC_KEY}{nonce}0102030400000001"),
    );
    assert_golden(
        ack(Some(250)),
        "02007ac5b940ed3f65c391965de8295fc5d25fca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c010203040000000100fa00b69f644c219d4695589c5d4ee55d4c41679b8f72e0d8139df0847a2100fb8886401400ce61e23489ffc32c183e0fa0afec5751a4487265509a25a957a22b06",
        &format!("{NODE_ID}{PUBLIC_KEY}{nonce}010203040000000100fa"),
    );
}
