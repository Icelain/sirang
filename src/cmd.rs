use crate::remote::groups::{AuthConfig, BasicAuth, BearerAuth, TunnelGroups};
use crate::{common::TunnelType, errors, local, quic, remote};
use base64::Engine;
use std::{net::SocketAddr, path::PathBuf, process::exit};

use clap::{arg, command, value_parser, Arg, ArgAction, ArgMatches, Command};

fn parse_positive_usize(s: &str) -> Result<usize, String> {
    let v: usize = s.parse().map_err(|_| format!("invalid integer: {s}"))?;
    if v == 0 {
        return Err("buffer size must be greater than 0".to_string());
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
                                .requires_all(["user", "http"]),
                        )
                        .arg(
                            arg!(--token <TOKEN> "Bearer token for the default group")
                                .required(false)
                                .requires("http"),
                        )
                        .arg(
                            Arg::new("connect-password")
                                .long("connect-password")
                                .value_name("PASS")
                                .help("Require this password from locals on connect (AUTH challenge)")
                                .required(false),
                        )
                        .arg(
                            arg!(-m --management <ADDRESS> "Management HTTP address for /metrics, /healthz, and /health")
                                .required(false)
                                .value_parser(value_parser!(SocketAddr)),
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
                                .requires_all(["user", "group"])
                                .conflicts_with("token"),
                        )
                        .arg(
                            arg!(--token <TOKEN> "Bearer token for registration")
                                .required(false)
                                .requires("group")
                                .conflicts_with_all(["user", "password"]),
                        )
                        .arg(
                            Arg::new("connect-password")
                                .long("connect-password")
                                .value_name("PASS")
                                .help("Password to send when remote challenges on connect")
                                .required(false),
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

    let mut log_builder = colog::default_builder();

    if !debug {
        log_builder.filter_level(log::LevelFilter::Info);
    } else {
        log_builder.filter_level(log::LevelFilter::Trace);
    }

    log_builder.init();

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
            if let Some(pw) = remote_matches.get_one::<String>("connect-password") {
                remote_config.connect_password = Some(pw.clone());
            }
        } else if let Some(forward_addr) = remote_matches.get_one::<SocketAddr>("forward") {
            remote_config.tcp_forward_address = Some(*forward_addr);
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

        // Certificate is fetched automatically from the remote on first connect.
        local_config.tls_cert = String::new();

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
}
