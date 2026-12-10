// The the original dialer has no Timeout set (net.Dial), so there is no deadline
// plumbing: connect and handshake block, matching the original.
#![allow(dead_code)]

use std::net::TcpStream;

use crate::common::Config;
use crate::conn::Conn;
use crate::errors::{GoError, GoResult};

// Ported from: net.SplitHostPort error semantics ("dial tcp: address X: ...")
fn split_host_port(addr: &str) -> Result<(String, String), GoError> {
    match addr.rfind(':') {
        None => Err(GoError::msg(format!(
            "dial tcp: address {}: missing port in address",
            addr
        ))),
        Some(i) => {
            let host = &addr[..i];
            let port = &addr[i + 1..];
            // bracketed IPv6 must contain the colon inside brackets
            if host.starts_with('[') && !host.ends_with(']') {
                return Err(GoError::msg(format!(
                    "dial tcp: address {}: missing ']' in address",
                    addr
                )));
            }
            if port.is_empty() {
                return Err(GoError::msg(format!(
                    "dial tcp: address {}: missing port in address",
                    addr
                )));
            }
            Ok((host.trim_start_matches('[').trim_end_matches(']').to_string(), port.to_string()))
        }
    }
}

fn parse_port(port: &str) -> Result<u16, GoError> {
    if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
        match port.parse::<u32>() {
            Ok(n) if n <= 65535 => Ok(n as u16),
            _ => Err(GoError::msg(format!(
                "dial tcp: address {}: invalid port",
                port
            ))),
        }
    } else if let Ok(named) = port.parse::<u16>() {
        Ok(named)
    } else {
        Err(GoError::msg(format!(
            "dial tcp: address {}: invalid port",
            port
        )))
    }
}

fn is_ip_literal(host: &str) -> bool {
    if let Some(stripped) = host.strip_prefix('[') {
        let h = stripped.trim_end_matches(']');
        return crate::handshake_client::hostname_in_sni_check_ipv6(h) || parse_ipv4_str(h);
    }
    parse_ipv4_str(host)
        || (host.contains(':') && crate::handshake_client::hostname_in_sni_check_ipv6(host))
}

fn parse_ipv4_str(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

/// Ported from: net.Dial("tcp", addr) — with the original error texts.
pub fn dial_tcp(addr: &str) -> GoResult<TcpStream> {
    // the original net.Dial: empty address → "dial tcp: missing address"
    if addr.is_empty() {
        return Err(GoError::msg("dial tcp: missing address"));
    }
    let (host, port_str) = split_host_port(addr)?;
    let port = parse_port(&port_str)?;

    if host.is_empty() {
        // original: ":port" dials the wildcard address (localhost).
        let target = format!("0.0.0.0:{}", port);
        return match TcpStream::connect(&target) {
            Ok(s) => Ok(s),
            Err(e) => Err(GoError::msg(format!(
                "dial tcp {}:{}: connect: {}",
                host,
                port,
                go_connect_error(&e)
            ))),
        };
    }

    if is_ip_literal(&host) {
        let target = format!("{}:{}", host, port);
        return match TcpStream::connect(&target) {
            Ok(s) => Ok(s),
            Err(e) => Err(GoError::msg(format!(
                "dial tcp {}: connect: {}",
                format_tcp_target(&host, port),
                go_connect_error(&e)
            ))),
        };
    }

    // DNS resolution (approved deviation: the original includes the resolver IP in the
    // error text; we omit it).
    use std::net::ToSocketAddrs;
    let addrs: Vec<std::net::SocketAddr> = match format!("{}:{}", host, port).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(_) => {
            return Err(GoError::msg(format!(
                "dial tcp: lookup {}: no such host",
                host
            )))
        }
    };
    if addrs.is_empty() {
        return Err(GoError::msg(format!(
            "dial tcp: lookup {}: no such host",
            host
        )));
    }

    // the original dialSerial reports the error of the FIRST address tried.
    let mut first_err: Option<std::io::Error> = None;
    for a in &addrs {
        match TcpStream::connect(a) {
            Ok(s) => return Ok(s),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    let first = &addrs[0];
    Err(GoError::msg(format!(
        "dial tcp {}: connect: {}",
        format_sock_addr(first),
        first_err.as_ref().map(go_connect_error).unwrap_or_default()
    )))
}

fn go_connect_error(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => "connection refused".to_string(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "i/o timeout".to_string(),
        std::io::ErrorKind::ConnectionReset => "connection reset by peer".to_string(),
        _ => match e.raw_os_error() {
            Some(113) => "no route to host".to_string(),
            _ => e.to_string(),
        },
    }
}

fn format_tcp_target(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

fn format_sock_addr(a: &std::net::SocketAddr) -> String {
    if a.is_ipv6() {
        format!("[{}]:{}", a.ip(), a.port())
    } else {
        format!("{}:{}", a.ip(), a.port())
    }
}

// tls.Client + conn.Handshake.
pub fn tls_dial(addr: &str, config: &Config) -> GoResult<Conn> {
    let stream = dial_tcp(addr)?;

    // If no ServerName is set, infer it from the hostname we're connecting to.
    let mut config = config.clone();
    if config.server_name.is_empty() {
        let (host, _) = split_host_port(addr).unwrap_or((addr.to_string(), String::new()));
        config.server_name = host;
    }

    let mut conn = Conn::new_with_config(stream, config.clone());
    match crate::handshake_client::client_handshake(&mut conn, &config, &mut rand::rngs::OsRng) {
        Ok(()) => {
            // original: DialWithDialer → conn.Handshake() → handshakes++ on success.
            conn.handshakes += 1;
            Ok(conn)
        }
        Err(e) => Err(e),
    }
}

/// client handshake — the `handshakeComplete` early return is commented out).
pub fn handshake(conn: &mut Conn) -> GoResult<()> {
    let config = conn.config.clone();
    let result = crate::handshake_client::client_handshake(conn, &config, &mut rand::rngs::OsRng);
    if let Err(_e) = &result {
        // If an error occurred during the handshake try to flush the alert
        // that might be left in the buffer.
        let _ = conn.flush();
    } else {
        conn.handshakes += 1;
    }
    result
}
