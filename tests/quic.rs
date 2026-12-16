#[cfg(test)]
mod quic_tests {

    use std::{net::SocketAddr, str::FromStr};

    use sirang::{
        common::proto::ProtoCommand,
        quic::{new_quic_connection, new_quic_server},
    };

    #[tokio::test]
    async fn test_create_new_quic_connection() {
        let server = new_quic_server(
            SocketAddr::from_str("127.0.0.1:0").unwrap(),
            include_str!("../test_cert.pem"),
            include_str!("../test_key.pem"),
        )
        .await
        .unwrap();

        let new_conn_result = new_quic_connection(
            server.local_addr().unwrap(),
            include_str!("../test_cert.pem"),
            "localhost",
        )
        .await;
        assert!(new_conn_result.is_ok());
    }

    #[tokio::test]
    async fn test_create_new_quic_server() {
        let socket_addr_result = SocketAddr::from_str("127.0.0.1:0");
        assert!(socket_addr_result.is_ok());
        let socket_addr = socket_addr_result.unwrap();

        let new_server_result = new_quic_server(
            socket_addr,
            include_str!("../test_cert.pem"),
            include_str!("../test_key.pem"),
        )
        .await;
        assert!(new_server_result.is_ok());
    }

    #[tokio::test]
    async fn test_server_client_bridge() {
        let mut server = new_quic_server(
            SocketAddr::from_str("127.0.0.1:0").unwrap(),
            include_str!("../test_cert.pem"),
            include_str!("../test_key.pem"),
        )
        .await
        .unwrap();

        let mut client_conn = new_quic_connection(
            server.local_addr().unwrap(),
            include_str!("../test_cert.pem"),
            "localhost",
        )
        .await
        .unwrap();
        assert!(client_conn.keep_alive(true).is_ok());

        let server_task = tokio::spawn(async move {
            let mut conn = server.accept().await.expect("expected client connection");
            let mut bdstream = conn
                .accept_bidirectional_stream()
                .await
                .unwrap()
                .expect("expected bidirectional stream");

            let recv_data = bdstream
                .receive()
                .await
                .unwrap()
                .expect("expected command bytes");
            assert_eq!(ProtoCommand::decode(recv_data), Some(ProtoCommand::Ack));

            bdstream.send(ProtoCommand::Ack.encode()).await.unwrap();
            bdstream.flush().await.unwrap();
        });

        let mut bdstream = client_conn.open_bidirectional_stream().await.unwrap();
        bdstream.send(ProtoCommand::Ack.encode()).await.unwrap();
        bdstream.flush().await.unwrap();

        let reply = bdstream
            .receive()
            .await
            .unwrap()
            .expect("expected ACK reply from server");
        assert_eq!(ProtoCommand::decode(reply), Some(ProtoCommand::Ack));

        server_task.await.unwrap();
        client_conn.close(6u32.into());
    }

    #[tokio::test]
    async fn test_resolve_and_connect_via_hostname() {
        let server = new_quic_server(
            SocketAddr::from_str("127.0.0.1:0").unwrap(),
            include_str!("../test_cert.pem"),
            include_str!("../test_key.pem"),
        )
        .await
        .unwrap();

        let port = server.local_addr().unwrap().port();
        let (_host, _p, addr) = sirang::quic::resolve_host_port(&format!("localhost:{port}"))
            .await
            .unwrap();

        let conn = new_quic_connection(addr, include_str!("../test_cert.pem"), "localhost").await;
        assert!(conn.is_ok());
    }
}
