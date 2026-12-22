use crate::remote::config::IpNet;
use crate::remote::groups::{AuthConfig, BasicAuth, BearerAuth, TunnelGroups};
use crate::{
    common::{init_logging, LogFormat, TunnelType},
    errors, local, quic, remote,
};
use base64::Engine;
use std::{net::SocketAddr, path::PathBuf, process::exit, time::Duration};

use clap::{arg, command, value_parser, Arg, ArgAction, ArgMatches, Command};

fn parse_positive_usize(s: &str) -> Result<usize, String> {
    let v: usize = s.parse().map_err(|_| format!("invalid integer: {s}"))?;
    if v == 0 {
        return Err("value must be greater than 0".to_string());
    }
    Ok(v)
}

fn parse_positive_u64(s: &str) -> Result<u64, String> {
    let v: u64 = s.parse().map_err(|_| format!("invalid integer: {s}"))?;
    if v == 0 {
        return Err("value must be greater than 0".to_string());
    }
    Ok(v)
}

pub fn build_cli() -> Command {
    command!()
        .about("A forward and reverse TCP tunnel over QUIC (reverst-style HTTP reverse tunnels supported)")
        .arg(
            arg!(-d --debug "Enable debug logging")
                .required(false)
                .global(true)
                .action(ArgAction::SetTrue),
        )
        .arg(
            arg!(-b --buffersize <SIZE> "Copy buffer size in bytes")
                .required(false)
                .global(true)
                .value_parser(parse_positive_usize),
        )
        .arg(
            Arg::new("log-format")
                .long("log-format")
                .value_name("FORMAT")
                .help("Log output format: text or json")
                .global(true)
                .env("SIRANG_LOG_FORMAT")
                .default_value("text")
                .value_parser(["text", "json"]),
        )
        .subcommand(
            Command::new("forward")
                .arg_required_else_help(true)
                .about("Forward tunnel: local TCP → remote QUIC → remote TCP target")
                .subcommand(
                    Command::new("remote")
                        .about("Run the remote side of a forward tunnel")
                        .arg(
                            arg!(-k --key <PATH> "Path to the TLS private key")
                                .required(true)
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            arg!(-c --cert <PATH> "Path to the TLS certificate")
                                .required(true)
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            arg!(-f --forward <ADDRESS> "TCP address to forward traffic to")
                                .required(true)
                                .value_parser(value_parser!(SocketAddr)),
                        )
                        .arg(
                            arg!(-q --quic <ADDRESS> "QUIC listen address")
                                .required(false)
                                .default_value("0.0.0.0:4433")
                                .value_parser(value_parser!(SocketAddr)),
                        )
                        .arg(
                            Arg::new("insecure-cert-server")
                                .long("insecure-cert-server")
                                .help("Serve TLS cert over plain TCP on QUIC port + 1 (dev only)")
                                .action(ArgAction::SetTrue),
                        )
                        .arg(
                            Arg::new("max-streams")
                                .long("max-streams")
                                .value_name("N")
                                .help("Maximum concurrent QUIC streams per client (default: 1024)")
                                .value_parser(parse_positive_u64),
                        ),
                )
                .subcommand(
                    Command::new("local")
                        .about("Run the local side of a forward tunnel")
                        .arg(
                            arg!(-r --remote <REMOTE> "Remote sirang instance as host:port (DNS names supported)")
                                .required(true),
                        )
                        .arg(
                            arg!(-l --local <ADDRESS> "Local TCP listen address")
                                .required(false)
                                .default_value("127.0.0.1:8080")
                                .value_parser(value_parser!(SocketAddr)),
                        )
                        .arg(
                            Arg::new("ca-cert")
                                .long("ca-cert")
                                .value_name("PATH")
                                .help("Path to a PEM CA/server certificate to trust (defaults to host OS root CAs)")
                                .conflicts_with("insecure-fetch-cert")
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            Arg::new("insecure-fetch-cert")
                                .long("insecure-fetch-cert")
                                .help("Fetch TLS cert over plain TCP from QUIC port + 1 (dev only)")
                                .conflicts_with("ca-cert")
                                .action(ArgAction::SetTrue),
                        )
                        .arg(
                            Arg::new("no-reconnect")
                                .long("no-reconnect")
                                .help("Exit instead of automatically reconnecting on transient disconnects")
                                .action(ArgAction::SetTrue),
                        )
                        .arg(
                            Arg::new("max-streams")
                                .long("max-streams")
                                .value_name("N")
                                .help("Maximum concurrent QUIC streams (default: 1024)")
                                .value_parser(parse_positive_u64),
                        ),
                ),
        )
        .subcommand(
            Command::new("reverse")
                .arg_required_else_help(true)
                .about("Reverse tunnel: expose local services via remote (TCP or HTTP groups)")
                .subcommand(
                    Command::new("remote")
                        .about("Run the remote side of a reverse tunnel")
                        .arg(
                            arg!(-k --key <PATH> "Path to the TLS private key")
                                .required(true)
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            arg!(-c --cert <PATH> "Path to the TLS certificate")
                                .required(true)
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            arg!(-q --quic <ADDRESS> "QUIC tunnel listen address")
                                .required(false)
                                .default_value("0.0.0.0:4433")
                                .value_parser(value_parser!(SocketAddr)),
                        )
                        .arg(
                            arg!(-t --tcp <ADDRESS> "Preferred per-client TCP listen (legacy mode)")
                                .required(false)
                                .default_value("0.0.0.0:5000")
                                .value_parser(value_parser!(SocketAddr)),
                        )
                        .arg(
                            arg!(-H --http <ADDRESS> "Shared HTTP listen address (reverst-style group mode)")
                                .required(false)
                                .value_parser(value_parser!(SocketAddr)),
                        )
                        .arg(
                            arg!(-g --groups <PATH> "Tunnel groups YAML file (reverst-compatible)")
                                .required(false)
                                .requires("http")
                                .conflicts_with_all(["group", "user", "password", "token"])
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            arg!(--group <NAME> "Default tunnel group name when not using --groups (default: localhost)")
                                .required(false)
                                .requires("http"),
                        )
                        .arg(
                            arg!(--user <USER> "Basic auth username for the default group")
                                .required(false)
                                .requires_all(["password", "http"]),
                        )
                        .arg(
                            arg!(--password <PASS> "Basic auth password for the default group")
                                .required(false)
                                .env("SIRANG_PASSWORD")
                                .requires_all(["user", "http"]),
                        )
                        .arg(
                            arg!(--token <TOKEN> "Bearer token for the default group")
                                .required(false)
                                .env("SIRANG_TOKEN")
                                .requires("http"),
                        )
                        .arg(
                            Arg::new("connect-password")
                                .long("connect-password")
                                .value_name("PASS")
                                .env("SIRANG_CONNECT_PASSWORD")
                                .help("Require this password from locals on connect (AUTH challenge)")
                                .required(false),
                        )
                        .arg(
                            arg!(-m --management <ADDRESS> "Management HTTP address for /metrics, /healthz, /health, and /readyz")
                                .required(false)
                                .value_parser(value_parser!(SocketAddr)),
                        )
                        .arg(
                            Arg::new("admin-token")
                                .long("admin-token")
                                .value_name("TOKEN")
                                .env("SIRANG_ADMIN_TOKEN")
                                .help("Bearer token enabling authenticated /admin/* API on --management")
                                .requires_all(["management", "http"])
                                .required(false),
                        )
                        .arg(
                            Arg::new("jwt-secret")
                                .long("jwt-secret")
                                .value_name("SECRET")
                                .env("SIRANG_JWT_SECRET")
                                .help("HS256 secret enabling stateless JWT registration and dynamic host routing")
                                .requires("http")
                                .required(false),
                        )
                        .arg(
                            Arg::new("trust-proxy")
                                .long("trust-proxy")
                                .value_name("IP_OR_CIDR")
                                .help("Trusted proxy IP or CIDR allowed to set X-Forwarded-Host/For (repeatable)")
                                .action(ArgAction::Append)
                                .requires("http")
                                .value_parser(value_parser!(IpNet)),
                        )
                        .arg(
                            Arg::new("insecure-cert-server")
                                .long("insecure-cert-server")
                                .help("Serve TLS cert over plain TCP on QUIC port + 1 (dev only)")
                                .action(ArgAction::SetTrue),
                        )
                        .arg(
                            Arg::new("max-connections")
                                .long("max-connections")
                                .value_name("N")
                                .help("Maximum concurrent public HTTP connections (default: 4096)")
                                .requires("http")
                                .value_parser(parse_positive_usize),
                        )
                        .arg(
                            Arg::new("max-clients-per-group")
                                .long("max-clients-per-group")
                                .value_name("N")
                                .help("Maximum active tunnel clients per group (default: 64)")
                                .requires("http")
                                .value_parser(parse_positive_usize),
                        )
                        .arg(
                            Arg::new("max-streams")
                                .long("max-streams")
                                .value_name("N")
                                .help("Maximum concurrent QUIC streams per client (default: 1024)")
                                .value_parser(parse_positive_u64),
                        )
                        .arg(
                            Arg::new("request-timeout")
                                .long("request-timeout")
                                .value_name("SECS")
                                .help("Upstream HTTP request header timeout in seconds (default: 60)")
                                .requires("http")
                                .value_parser(parse_positive_u64),
                        )
                        .arg(
                            Arg::new("shutdown-timeout")
                                .long("shutdown-timeout")
                                .value_name("SECS")
                                .help("Graceful in-flight request drain timeout in seconds (default: 15)")
                                .requires("http")
                                .value_parser(parse_positive_u64),
                        ),
                )
                .subcommand(
                    Command::new("local")
                        .about("Run the local side of a reverse tunnel")
                        .arg(
                            arg!(-r --remote <REMOTE> "Remote sirang instance as host:port (DNS names supported)")
                                .required(true),
                        )
                        .arg(
                            arg!(-l --local <ADDRESS> "Local TCP/HTTP address to tunnel")
                                .required(false)
                                .default_value("127.0.0.1:8080")
                                .value_parser(value_parser!(SocketAddr)),
                        )
                        .arg(
                            arg!(-H --http "Parse HTTP on streams and print requests")
                                .required(false)
                                .action(ArgAction::SetTrue),
                        )
                        .arg(
                            arg!(--group <NAME> "Register into this tunnel group (enables reverst-style HTTP proxy)")
                                .required(false),
                        )
                        .arg(
                            arg!(--user <USER> "Basic auth username for registration")
                                .required(false)
                                .requires_all(["password", "group"])
                                .conflicts_with("token"),
                        )
                        .arg(
                            arg!(--password <PASS> "Basic auth password for registration")
                                .required(false)
                                .env("SIRANG_PASSWORD")
                                .requires_all(["user", "group"])
                                .conflicts_with("token"),
                        )
                        .arg(
                            arg!(--token <TOKEN> "Bearer token for registration")
                                .required(false)
                                .env("SIRANG_TOKEN")
                                .requires("group")
                                .conflicts_with_all(["user", "password"]),
                        )
                        .arg(
                            Arg::new("connect-password")
                                .long("connect-password")
                                .value_name("PASS")
                                .env("SIRANG_CONNECT_PASSWORD")
                                .help("Password to send when remote challenges on connect")
                                .required(false),
                        )
                        .arg(
                            Arg::new("ca-cert")
                                .long("ca-cert")
                                .value_name("PATH")
                                .help("Path to a PEM CA/server certificate to trust (defaults to host OS root CAs)")
                                .conflicts_with("insecure-fetch-cert")
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            Arg::new("insecure-fetch-cert")
                                .long("insecure-fetch-cert")
                                .help("Fetch TLS cert over plain TCP from QUIC port + 1 (dev only)")
                                .conflicts_with("ca-cert")
                                .action(ArgAction::SetTrue),
                        )
                        .arg(
                            Arg::new("no-reconnect")
                                .long("no-reconnect")
                                .help("Exit instead of automatically reconnecting on transient disconnects")
                                .action(ArgAction::SetTrue),
                        )
                        .arg(
                            Arg::new("max-streams")
                                .long("max-streams")
                                .value_name("N")
                                .help("Maximum concurrent QUIC streams (default: 1024)")
                                .value_parser(parse_positive_u64),
                        ),
                ),
        )
        .arg_required_else_help(true)
}

pub async fn execute() {
    let matches = build_cli().get_matches();

    if let Err(e) = handle_matches(matches).await {
        log::error!("Error occurred: {e}");
        exit(1);
    }
}

async fn handle_matches(
    arg_matches: ArgMatches,
) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    let debug = arg_matches.get_flag("debug");
    let buffersize = arg_matches.get_one::<usize>("buffersize").copied();

    let mut tunnel_type = TunnelType::Forward;

    let cmd_matches = match arg_matches.subcommand_matches("forward") {
        Some(m) => m,
        None => {
            tunnel_type = TunnelType::Reverse;
            match arg_matches.subcommand_matches("reverse") {
                Some(m) => m,
                None => {
                    exit(0);
                }
            }
        }
    };

    let log_format = match arg_matches
        .get_one::<String>("log-format")
        .map(String::as_str)
    {
        Some("json") => LogFormat::Json,
        _ => LogFormat::Text,
    };
    init_logging(log_format, debug);

    if let Some(remote_matches) = cmd_matches.subcommand_matches("remote") {
        let mut remote_config = remote::config::RemoteConfig::new(&tunnel_type);

        if tunnel_type == TunnelType::Reverse {
            if let Some(tcp_addr) = remote_matches.get_one::<SocketAddr>("tcp") {
                remote_config.tcp_reverse_address = Some(*tcp_addr);
            }

            if let Some(http_addr) = remote_matches.get_one::<SocketAddr>("http") {
                remote_config.http_address = Some(*http_addr);
            }

            if let Some(groups_path) = remote_matches.get_one::<PathBuf>("groups") {
                if !groups_path.exists() {
                    return Err(Box::new(errors::GenericError(format!(
                        "Groups file not found: {}",
                        groups_path.display()
                    ))));
                }
                remote_config.tunnel_groups = Some(TunnelGroups::from_file(groups_path)?);
                remote_config.groups_path = Some(groups_path.clone());
            } else if remote_config.http_address.is_some() {
                // Default single group for local reverst-style setups.
                let name = remote_matches
                    .get_one::<String>("group")
                    .map(|s| s.as_str())
                    .unwrap_or("localhost");
                let mut auth = AuthConfig::default();
                if let (Some(user), Some(pass)) = (
                    remote_matches.get_one::<String>("user"),
                    remote_matches.get_one::<String>("password"),
                ) {
                    auth.basic = Some(BasicAuth {
                        username: user.clone(),
                        password: pass.clone(),
                    });
                }
                if let Some(token) = remote_matches.get_one::<String>("token") {
                    auth.bearer = Some(BearerAuth {
                        token: token.clone(),
                    });
                }
                let mut hosts = vec!["localhost".to_string(), "127.0.0.1".to_string()];
                if !hosts.iter().any(|h| h.eq_ignore_ascii_case(name)) {
                    hosts.push(name.to_string());
                }
                remote_config.set_default_group(name, hosts, auth);
            }

            if let Some(mgmt) = remote_matches.get_one::<SocketAddr>("management") {
                remote_config.management_address = Some(*mgmt);
            }
            if let Some(tok) = remote_matches.get_one::<String>("admin-token") {
                remote_config.admin_token = Some(tok.clone());
            }
            if let Some(secret) = remote_matches.get_one::<String>("jwt-secret") {
                remote_config.jwt_secret = Some(secret.clone());
            }
            if let Some(pw) = remote_matches.get_one::<String>("connect-password") {
                remote_config.connect_password = Some(pw.clone());
            }
            if let Some(proxies) = remote_matches.get_many::<IpNet>("trust-proxy") {
                remote_config.trusted_proxies = proxies.copied().collect();
            }
            if let Some(max_conns) = remote_matches.get_one::<usize>("max-connections") {
                remote_config.max_connections = *max_conns;
            }
            if let Some(max_clients) = remote_matches.get_one::<usize>("max-clients-per-group") {
                remote_config.max_clients_per_group = *max_clients;
            }
            if let Some(req_to) = remote_matches.get_one::<u64>("request-timeout") {
                remote_config.request_timeout = Duration::from_secs(*req_to);
            }
            if let Some(shut_to) = remote_matches.get_one::<u64>("shutdown-timeout") {
                remote_config.shutdown_timeout = Duration::from_secs(*shut_to);
            }
        } else if let Some(forward_addr) = remote_matches.get_one::<SocketAddr>("forward") {
            remote_config.tcp_forward_address = Some(*forward_addr);
        }

        remote_config.insecure_cert_server = remote_matches.get_flag("insecure-cert-server");
        if let Some(max_streams) = remote_matches.get_one::<u64>("max-streams") {
            remote_config.quic_limits.max_open_streams = *max_streams;
        }

        if let Some(addr) = remote_matches.get_one::<SocketAddr>("quic") {
            remote_config.quic_address = *addr;
        }

        if let Some(tls_cert_file) = remote_matches.get_one::<PathBuf>("cert") {
            if !tls_cert_file.exists() {
                return Err(Box::new(errors::GenericError(
                    "TLS certificate file doesn't exist".to_string(),
                )));
            }

            remote_config.tls_cert = std::fs::read_to_string(tls_cert_file)?;
        }
        if let Some(tls_key_file) = remote_matches.get_one::<PathBuf>("key") {
            if !tls_key_file.exists() {
                return Err(Box::new(errors::GenericError(
                    "TLS key file doesn't exist".to_string(),
                )));
            }

            remote_config.tls_key = std::fs::read_to_string(tls_key_file)?;
        }

        if let Some(buffer_size) = buffersize {
            if remote_config.is_group_http_mode() {
                log::warn!("--buffersize has no effect in HTTP group mode");
            }
            remote_config.buffer_size = buffer_size;
        }

        remote::start_remote(remote_config).await?;
    } else if let Some(local_matches) = cmd_matches.subcommand_matches("local") {
        let mut local_config = local::config::LocalConfig::new(&tunnel_type);

        if let Some(local_addr) = local_matches.get_one::<SocketAddr>("local") {
            local_config.local_tcp_server_addr = *local_addr;
        }

        let remote_host_port = local_matches
            .get_one::<String>("remote")
            .ok_or_else(|| {
                Box::new(errors::GenericError(
                    "Remote address is required".to_string(),
                )) as Box<dyn std::error::Error + Send + Sync + 'static>
            })?;

        let (host, _port, addr) = quic::resolve_host_port(remote_host_port).await?;
        local_config.remote_host = host;
        local_config.remote_quic_server_addr = addr;

        local_config.insecure_fetch_cert = local_matches.get_flag("insecure-fetch-cert");
        local_config.reconnect = !local_matches.get_flag("no-reconnect");
        if let Some(max_streams) = local_matches.get_one::<u64>("max-streams") {
            local_config.quic_limits.max_open_streams = *max_streams;
        }
        if let Some(ca_cert_path) = local_matches.get_one::<PathBuf>("ca-cert") {
            if !ca_cert_path.exists() {
                return Err(Box::new(errors::GenericError(format!(
                    "CA certificate file doesn't exist: {}",
                    ca_cert_path.display()
                ))));
            }
            local_config.tls_cert = std::fs::read_to_string(ca_cert_path)?;
        } else {
            local_config.tls_cert = String::new();
        }

        if tunnel_type == TunnelType::Reverse {
            local_config.http_mode = local_matches.get_flag("http");
            if let Some(group) = local_matches.get_one::<String>("group") {
                local_config.tunnel_group = Some(group.clone());
            }
            local_config.authorization = build_authorization(local_matches);
            if let Some(pw) = local_matches.get_one::<String>("connect-password") {
                local_config.connect_password = Some(pw.clone());
            }
        }

        if let Some(buffer_size) = buffersize {
            if tunnel_type == TunnelType::Reverse
                && (local_config.http_mode || local_config.tunnel_group.is_some())
            {
                log::warn!("--buffersize has no effect in HTTP mode");
            }
            local_config.buffer_size = buffer_size;
        }

        local::start_local(local_config).await?;
    }

    Ok(())
}

fn build_authorization(matches: &ArgMatches) -> Option<String> {
    if let Some(token) = matches.get_one::<String>("token") {
        return Some(format!("Bearer {token}"));
    }
    if let (Some(user), Some(pass)) = (
        matches.get_one::<String>("user"),
        matches.get_one::<String>("password"),
    ) {
        let cred = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        return Some(format!("Basic {cred}"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::build_cli;

    #[test]
    fn cli_debug_assert() {
        build_cli().debug_assert();
    }

    #[test]
    fn global_flags_work_before_and_after_subcommands() {
        let m1 = build_cli()
            .try_get_matches_from([
                "sirang",
                "forward",
                "--debug",
                "-b",
                "65536",
                "local",
                "-r",
                "localhost:4433",
            ])
            .unwrap();
        assert!(m1.get_flag("debug"));
        assert_eq!(m1.get_one::<usize>("buffersize").copied(), Some(65536));

        let m2 = build_cli()
            .try_get_matches_from([
                "sirang",
                "forward",
                "local",
                "-r",
                "localhost:4433",
                "--debug",
                "-b",
                "65536",
            ])
            .unwrap();
        assert!(m2.get_flag("debug"));
        assert_eq!(m2.get_one::<usize>("buffersize").copied(), Some(65536));
    }

    #[test]
    fn buffersize_rejects_zero() {
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "forward",
                "local",
                "-r",
                "localhost:4433",
                "-b",
                "0",
            ])
            .is_err());
    }

    #[test]
    fn reverse_local_has_default_local_address() {
        let m = build_cli()
            .try_get_matches_from(["sirang", "reverse", "local", "-r", "localhost:4433"])
            .unwrap();
        let local = m
            .subcommand_matches("reverse")
            .unwrap()
            .subcommand_matches("local")
            .unwrap();
        assert_eq!(
            local
                .get_one::<std::net::SocketAddr>("local")
                .unwrap()
                .to_string(),
            "127.0.0.1:8080"
        );
    }

    #[test]
    fn reverse_remote_rejects_groups_without_http() {
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "remote",
                "-k",
                "test_key.pem",
                "-c",
                "test_cert.pem",
                "-g",
                "examples/groups.yml",
            ])
            .is_err());
    }

    #[test]
    fn reverse_remote_rejects_partial_basic_auth() {
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "remote",
                "-k",
                "test_key.pem",
                "-c",
                "test_cert.pem",
                "--http",
                "127.0.0.1:8181",
                "--user",
                "alice",
            ])
            .is_err());
    }

    #[test]
    fn reverse_remote_rejects_groups_with_inline_group_flags() {
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "remote",
                "-k",
                "test_key.pem",
                "-c",
                "test_cert.pem",
                "--http",
                "127.0.0.1:8181",
                "-g",
                "examples/groups.yml",
                "--group",
                "custom",
            ])
            .is_err());
    }

    #[test]
    fn reverse_local_rejects_mixed_or_orphan_auth() {
        // --user without --password
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "local",
                "-r",
                "localhost:4433",
                "--group",
                "g",
                "--user",
                "alice",
            ])
            .is_err());

        // --token without --group
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "local",
                "-r",
                "localhost:4433",
                "--token",
                "secret",
            ])
            .is_err());

        // both --token and --user/--password
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "local",
                "-r",
                "localhost:4433",
                "--group",
                "g",
                "--user",
                "alice",
                "--password",
                "pw",
                "--token",
                "secret",
            ])
            .is_err());
    }

    #[test]
    fn phase1_remote_and_local_flags_parse_and_validate() {
        let m = build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "remote",
                "-k",
                "test_key.pem",
                "-c",
                "test_cert.pem",
                "--http",
                "127.0.0.1:8181",
                "--trust-proxy",
                "127.0.0.1",
                "--trust-proxy",
                "10.0.0.0/8",
                "--max-connections",
                "1024",
                "--max-clients-per-group",
                "16",
                "--max-streams",
                "512",
                "--request-timeout",
                "30",
                "--shutdown-timeout",
                "10",
                "--insecure-cert-server",
            ])
            .unwrap();
        let rem = m
            .subcommand_matches("reverse")
            .unwrap()
            .subcommand_matches("remote")
            .unwrap();
        assert_eq!(rem.get_many::<crate::remote::config::IpNet>("trust-proxy").unwrap().count(), 2);
        assert_eq!(rem.get_one::<usize>("max-connections").copied(), Some(1024));
        assert_eq!(rem.get_one::<usize>("max-clients-per-group").copied(), Some(16));
        assert_eq!(rem.get_one::<u64>("max-streams").copied(), Some(512));
        assert_eq!(rem.get_one::<u64>("request-timeout").copied(), Some(30));
        assert_eq!(rem.get_one::<u64>("shutdown-timeout").copied(), Some(10));
        assert!(rem.get_flag("insecure-cert-server"));

        // --ca-cert and --insecure-fetch-cert conflict
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "local",
                "-r",
                "localhost:4433",
                "--ca-cert",
                "test_cert.pem",
                "--insecure-fetch-cert",
            ])
            .is_err());

        // --trust-proxy requires --http and valid CIDR
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "remote",
                "-k",
                "test_key.pem",
                "-c",
                "test_cert.pem",
                "--trust-proxy",
                "127.0.0.1",
            ])
            .is_err());
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "remote",
                "-k",
                "test_key.pem",
                "-c",
                "test_cert.pem",
                "--http",
                "127.0.0.1:8181",
                "--trust-proxy",
                "10.0.0.0/99",
            ])
            .is_err());

        // --no-reconnect parses cleanly
        let l = build_cli()
            .try_get_matches_from([
                "sirang",
                "forward",
                "local",
                "-r",
                "localhost:4433",
                "--ca-cert",
                "test_cert.pem",
                "--no-reconnect",
            ])
            .unwrap();
        let loc = l
            .subcommand_matches("forward")
            .unwrap()
            .subcommand_matches("local")
            .unwrap();
        assert!(loc.get_flag("no-reconnect"));
    }

    #[test]
    fn phase2_flags_parse_and_validate() {
        let m = build_cli()
            .try_get_matches_from([
                "sirang",
                "--log-format",
                "json",
                "reverse",
                "remote",
                "-k",
                "test_key.pem",
                "-c",
                "test_cert.pem",
                "--http",
                "127.0.0.1:8181",
                "--management",
                "127.0.0.1:9090",
                "--admin-token",
                "adm-secret",
                "--jwt-secret",
                "jwt-signing-key",
            ])
            .unwrap();
        assert_eq!(m.get_one::<String>("log-format").map(String::as_str), Some("json"));
        let rem = m
            .subcommand_matches("reverse")
            .unwrap()
            .subcommand_matches("remote")
            .unwrap();
        assert_eq!(
            rem.get_one::<String>("admin-token").map(String::as_str),
            Some("adm-secret")
        );
        assert_eq!(
            rem.get_one::<String>("jwt-secret").map(String::as_str),
            Some("jwt-signing-key")
        );

        // --admin-token requires --management and --http
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "reverse",
                "remote",
                "-k",
                "test_key.pem",
                "-c",
                "test_cert.pem",
                "--http",
                "127.0.0.1:8181",
                "--admin-token",
                "adm-secret",
            ])
            .is_err());

        // invalid --log-format rejected
        assert!(build_cli()
            .try_get_matches_from([
                "sirang",
                "--log-format",
                "xml",
                "forward",
                "local",
                "-r",
                "localhost:4433",
            ])
            .is_err());
    }
}
