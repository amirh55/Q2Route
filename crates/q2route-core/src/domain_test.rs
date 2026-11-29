//! Target parsing for domain/URL/IP connectivity tests.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Parses a domain, URL, or IP literal (with optional port) into `(host, port)`.
///
/// - Accepts `example.com`, `https://Example.com/path?q`, `example.com:8443`,
///   IDN or uppercase names (trimmed, lowercased, trailing dot stripped), and
///   IPv4/IPv6 literals (including `[::1]:443`).
/// - Defaults port to `443`, or `80` for an `http://` scheme.
/// - Rejects empty input, spaces, ports above `65535` (or `0`), and invalid labels.
pub fn parse_target(raw: &str) -> Result<(String, u16), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("target cannot be empty".into());
    }
    if s.chars().any(char::is_whitespace) {
        return Err("target cannot contain spaces".into());
    }

    let (default_port, rest) = if let Some((scheme, after)) = s.split_once("://") {
        if scheme.eq_ignore_ascii_case("https") {
            (443, after)
        } else if scheme.eq_ignore_ascii_case("http") {
            (80, after)
        } else {
            return Err(format!("unsupported URL scheme '{scheme}'"));
        }
    } else {
        (443, s)
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("missing host".into());
    }
    if authority.contains('@') {
        return Err("userinfo is not supported".into());
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_str, tail)) = after_open.split_once(']') else {
            return Err("unclosed '[' in IPv6 literal".into());
        };
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv6 address '{ip_str}'"))?;
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err("unexpected characters after ']'".into());
        };
        return Ok((ip.to_string(), port));
    }

    if let Ok(ip) = authority.parse::<Ipv6Addr>() {
        return Ok((ip.to_string(), default_port));
    }

    let (host_part, port) = match authority.split_once(':') {
        Some((h, p)) => (h, parse_port(p)?),
        None => (authority, default_port),
    };

    let host = host_part.trim_end_matches('.').to_lowercase();
    if host.is_empty() {
        return Err("missing host".into());
    }

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok((ip.to_string(), port));
    }

    validate_domain(&host)?;
    Ok((host, port))
}

fn parse_port(s: &str) -> Result<u16, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port '{s}'"));
    }
    let port: u16 = s.parse().map_err(|_| format!("port out of range '{s}'"))?;
    if port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    Ok(port)
}

fn validate_domain(host: &str) -> Result<(), String> {
    if host.len() > 253 {
        return Err("domain name is too long".into());
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err("domain has an empty label".into());
        }
        if label.len() > 63 {
            return Err(format!("domain label '{label}' is too long"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "domain label '{label}' cannot start or end with '-'"
            ));
        }
        if !label
            .chars()
            .all(|c| (c.is_ascii_alphanumeric() || c == '-' || !c.is_ascii()) && !c.is_control())
        {
            return Err(format!("invalid character in domain '{host}'"));
        }
    }
    Ok(())
}
