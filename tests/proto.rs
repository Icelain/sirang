//! Integration-style coverage for the control protocol.

use bytes::Bytes;
use sirang::common::proto::ProtoCommand;
use std::net::SocketAddr;
use std::str::FromStr;

#[test]
fn all_commands_roundtrip() {
    let cases = vec![
        ProtoCommand::Closed,
        ProtoCommand::Ack,
        ProtoCommand::Registered,
        ProtoCommand::Connected(SocketAddr::from_str("[::1]:9").unwrap()),
        ProtoCommand::Connected(SocketAddr::from_str("10.0.0.1:4433").unwrap()),
        ProtoCommand::Register {
            group: "g1".into(),
            authorization: None,
        },
        ProtoCommand::Register {
            group: "g2".into(),
            authorization: Some("Bearer tok".into()),
        },
        ProtoCommand::RegisterErr("nope".into()),
        ProtoCommand::AuthRequired,
        ProtoCommand::AuthOk,
        ProtoCommand::Auth("s3cret word".into()),
        ProtoCommand::AuthErr("bad".into()),
    ];
    for cmd in cases {
        let bytes = cmd.encode();
        let back = ProtoCommand::decode(bytes).expect("decode");
        assert_eq!(back, cmd);
    }
}

#[test]
fn rejects_garbage() {
    for raw in [
        b"" as &[u8],
        b" ",
        b"FOO",
        b"REGISTER",
        b"REGISTER ",
        b"REGISTER g Basic",
        b"CONNECTED x",
    ] {
        assert!(ProtoCommand::decode(Bytes::copy_from_slice(raw)).is_none());
    }
}
