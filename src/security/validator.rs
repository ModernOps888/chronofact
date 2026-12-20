use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
    #[error("SSRF Blocked: URL resolves to private or loopback network ({0})")]
    SsrfBlocked(String),
    #[error("Disallowed scheme: {0}. Only http and https are allowed.")]
    DisallowedScheme(String),
    #[error("Path traversal detected: {0}")]
    PathTraversal(String),
    #[error("Path outside allowed project root: {0}")]
    PathOutsideRoot(String),
}

pub struct SecurityValidator;

impl SecurityValidator {
    /// Validates an outbound URL to prevent Server-Side Request Forgery (SSRF)
    pub fn validate_outbound_url(raw_url: &str) -> Result<Url, SecurityError> {
        let parsed = Url::parse(raw_url).map_err(|e| SecurityError::InvalidUrl(e.to_string()))?;

        // 1. Enforce HTTPS or HTTP only
        match parsed.scheme() {
            "http" | "https" => {}
            other => return Err(SecurityError::DisallowedScheme(other.to_string())),
        }

        // 2. Validate Host
        let host_raw = parsed.host_str().ok_or_else(|| SecurityError::InvalidUrl("Missing host".to_string()))?;
        let host_str = host_raw.trim_end_matches('.');

        // Fast-path block for obvious localhost strings
        let lower_host = host_str.to_lowercase();
        if lower_host == "localhost"
            || lower_host.ends_with(".localhost")
            || lower_host.ends_with(".local")
            || lower_host.ends_with(".internal")
        {
            return Err(SecurityError::SsrfBlocked(host_str.to_string()));
        }

        // 3. Resolve DNS and inspect target IP addresses
        let port = parsed.port_or_known_default().unwrap_or(80);
        let socket_addrs: Vec<_> = format!("{}:{}", host_str, port)
            .to_socket_addrs()
            .map_err(|e| SecurityError::InvalidUrl(format!("DNS resolution failed: {}", e)))?
            .collect();

        if socket_addrs.is_empty() {
            return Err(SecurityError::InvalidUrl("DNS resolution returned no addresses".to_string()));
        }

        for addr in socket_addrs {
            let ip = addr.ip();
            if Self::is_private_or_restricted_ip(ip) {
                return Err(SecurityError::SsrfBlocked(format!("{}: {}", host_str, ip)));
            }
        }

        Ok(parsed)
    }

    /// Checks if an IP is loopback, link-local, private, CGNAT, or multicast
    pub fn is_private_or_restricted_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                // 127.0.0.0/8 (Loopback)
                if octets[0] == 127 { return true; }
                // 10.0.0.0/8 (Private)
                if octets[0] == 10 { return true; }
                // 172.16.0.0/12 (Private)
                if octets[0] == 172 && (16..=31).contains(&octets[1]) { return true; }
                // 192.168.0.0/16 (Private)
                if octets[0] == 192 && octets[1] == 168 { return true; }
                // 169.254.0.0/16 (Link Local / Cloud Metadata 169.254.169.254)
                if octets[0] == 169 && octets[1] == 254 { return true; }
                // 100.64.0.0/10 (Carrier-Grade NAT)
                if octets[0] == 100 && (64..=127).contains(&octets[1]) { return true; }
                // 192.0.0.0/24 (IETF Protocol Assignments) & 192.0.2.0/24 (TEST-NET-1)
                if octets[0] == 192 && octets[1] == 0 && (octets[2] == 0 || octets[2] == 2) { return true; }
                // 198.18.0.0/15 (Benchmarking) & 198.51.100.0/24 (TEST-NET-2)
                if octets[0] == 198 && ((18..=19).contains(&octets[1]) || (octets[1] == 51 && octets[2] == 100)) { return true; }
                // 203.0.113.0/24 (TEST-NET-3)
                if octets[0] == 203 && octets[1] == 0 && octets[2] == 113 { return true; }
                // 0.0.0.0/8
                if octets[0] == 0 { return true; }
                // 224.0.0.0/4 (Multicast & Reserved)
                if octets[0] >= 224 { return true; }
                false
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() {
                    return true;
                }
                // Check IPv4-mapped IPv6 (::ffff:x.x.x.x)
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return Self::is_private_or_restricted_ip(IpAddr::V4(v4));
                }
                let segs = v6.segments();
                // Check IPv4-compatible IPv6 (::x.x.x.x) or NAT64 well-known prefix (64:ff9b::/96) or local NAT64 (64:ff9b:1::/48)
                let is_v4_compat = segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
                let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
                let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
                if is_nat64_local {
                    return true;
                }
                if is_v4_compat || is_nat64 {
                    let v4 = std::net::Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        segs[6] as u8,
                        (segs[7] >> 8) as u8,
                        segs[7] as u8,
                    );
                    return Self::is_private_or_restricted_ip(IpAddr::V4(v4));
                }
                // Check 6to4 (2002::/16) embedded IPv4 address
                if segs[0] == 0x2002 {
                    let v4 = std::net::Ipv4Addr::new(
                        (segs[1] >> 8) as u8,
                        segs[1] as u8,
                        (segs[2] >> 8) as u8,
                        segs[2] as u8,
                    );
                    if Self::is_private_or_restricted_ip(IpAddr::V4(v4)) {
                        return true;
                    }
                }
                // Check Teredo (2001:0000::/32), Discard-only (0100::/64), and Documentation (2001:0db8::/32)
                if (segs[0] == 0x2001 && segs[1] == 0x0000)
                    || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
                    || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                {
                    return true;
                }
                // Check IPv6 Unique Local addresses (fc00::/7)
                let seg0 = segs[0];
                if (seg0 & 0xfe00) == 0xfc00 {
                    return true;
                }
                // Check IPv6 Link-Local unicast (fe80::/10)
                if (seg0 & 0xffc0) == 0xfe80 {
                    return true;
                }
                // Check IPv6 Multicast (ff00::/8)
                if (seg0 & 0xff00) == 0xff00 {
                    return true;
                }
                false
            }
        }
    }

    /// Like `is_private_or_restricted_ip`, except loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/8`)
    /// is permitted strictly for static `servers.json` local upstreams while cloud metadata and RFC 1918 LAN remain blocked.
    pub fn is_restricted_non_loopback_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) if v4.is_loopback() => false,
            IpAddr::V6(v6) if v6.is_loopback() => false,
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if v4.is_loopback() {
                        return false;
                    }
                }
                Self::is_private_or_restricted_ip(IpAddr::V6(v6))
            }
            other => Self::is_private_or_restricted_ip(other),
        }
    }

    /// Enforces that a filesystem path stays safely inside a root workspace directory
    pub fn validate_safe_path(root: &Path, target: &Path) -> Result<PathBuf, SecurityError> {
        if let Some(s) = target.to_str() {
            if Self::is_network_or_device_path(s) {
                return Err(SecurityError::PathTraversal(
                    "Network UNC or device path rejected".to_string(),
                ));
            }
        }
        let canonical_root = root.canonicalize().map_err(|e| {
            SecurityError::PathTraversal(format!("Cannot canonicalize root: {}", e))
        })?;

        // First lexically normalize without allowing `..` to escape either `root` (for relative paths)
        // or filesystem root (for absolute paths) — prevents Windows `C:\..\..` canonicalizing back to `C:\`.
        let normalized_candidate = if target.is_relative() {
            let mut buf = canonical_root.clone();
            let mut rel_depth: usize = 0;
            for comp in target.components() {
                match comp {
                    std::path::Component::Normal(p) => {
                        buf.push(p);
                        rel_depth += 1;
                    }
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        if rel_depth == 0 {
                            return Err(SecurityError::PathTraversal(
                                "Path escapes root via ..".to_string(),
                            ));
                        }
                        rel_depth -= 1;
                        buf.pop();
                    }
                    std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                        return Err(SecurityError::PathTraversal(
                            "Unexpected root/prefix in relative path".to_string(),
                        ));
                    }
                }
            }
            buf
        } else {
            let mut buf = PathBuf::new();
            let mut norm_depth: usize = 0;
            for comp in target.components() {
                match comp {
                    std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                        buf.push(comp.as_os_str());
                    }
                    std::path::Component::Normal(p) => {
                        buf.push(p);
                        norm_depth += 1;
                    }
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        if norm_depth == 0 {
                            return Err(SecurityError::PathTraversal(
                                "Path escapes filesystem root via ..".to_string(),
                            ));
                        }
                        norm_depth -= 1;
                        buf.pop();
                    }
                }
            }
            buf
        };

        // Canonicalize candidate if it exists, otherwise canonicalize the deepest existing ancestor
        // (prevents symlink traversal through an intermediate existing directory when leaf doesn't exist)
        let canonical_candidate = match normalized_candidate.canonicalize() {
            Ok(c) => c,
            Err(_) => {
                let mut suffix_parts: Vec<std::ffi::OsString> = Vec::new();
                let mut probe = normalized_candidate.as_path();
                let canonical_ancestor = loop {
                    if let Ok(canon) = probe.canonicalize() {
                        break canon;
                    }
                    let name = probe.file_name().ok_or_else(|| {
                        SecurityError::PathTraversal("Cannot resolve existing ancestor within root".to_string())
                    })?;
                    if name == ".." {
                        return Err(SecurityError::PathTraversal("Path escapes root via ..".to_string()));
                    }
                    suffix_parts.push(name.to_os_string());
                    probe = probe.parent().ok_or_else(|| {
                        SecurityError::PathTraversal("Path escapes filesystem root".to_string())
                    })?;
                };

                if !canonical_ancestor.starts_with(&canonical_root) {
                    return Err(SecurityError::PathOutsideRoot(format!(
                        "Existing ancestor {:?} is outside root {:?}",
                        canonical_ancestor, canonical_root
                    )));
                }

                let mut resolved = canonical_ancestor;
                for part in suffix_parts.into_iter().rev() {
                    if part == "." {
                        continue;
                    }
                    if part == ".." {
                        return Err(SecurityError::PathTraversal("Path escapes root via ..".to_string()));
                    }
                    resolved.push(part);
                }
                resolved
            }
        };

        if !canonical_candidate.starts_with(&canonical_root) {
            return Err(SecurityError::PathOutsideRoot(format!(
                "Candidate {:?} is outside root {:?}",
                canonical_candidate, canonical_root
            )));
        }

        Ok(canonical_candidate)
    }

    /// Returns true if a path targets a Windows UNC network share, NT `\??\` device namespace, reserved DOS device name, or contains NUL bytes.
    pub fn is_network_or_device_path(raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.contains('\0')
            || trimmed.starts_with("\\\\")
            || trimmed.starts_with("//")
            || trimmed.starts_with(r"\??\")
            || trimmed.starts_with("/??/")
        {
            return true;
        }
        let tail = trimmed
            .rsplit(['/', '\\'])
            .find(|seg| !seg.is_empty())
            .unwrap_or("");
        let stem = tail.split('.').next().unwrap_or("").to_ascii_uppercase();
        matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
    }
}

/// Connection-time DNS resolver that pins resolved IPs against `SecurityValidator::is_private_or_restricted_ip`,
/// eliminating DNS-rebinding TOCTOU between pre-flight URL validation and socket connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct SafeSsrfDnsResolver;

impl Resolve for SafeSsrfDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().trim_end_matches('.').to_string();
        Box::pin(async move {
            let lower = host.to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower == "metadata.goog"
            {
                return Err(Box::new(SecurityError::SsrfBlocked(host))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let addrs: Vec<SocketAddr> = tokio::task::spawn_blocking({
                let host_lookup = host.clone();
                move || (host_lookup.as_str(), 0u16).to_socket_addrs().map(|it| it.collect())
            })
            .await
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;

            if addrs.is_empty() {
                return Err(Box::new(SecurityError::InvalidUrl(
                    "DNS resolution returned no addresses".to_string(),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            for addr in &addrs {
                if SecurityValidator::is_private_or_restricted_ip(addr.ip()) {
                    return Err(Box::new(SecurityError::SsrfBlocked(format!(
                        "{}: {}",
                        host,
                        addr.ip()
                    ))) as Box<dyn std::error::Error + Send + Sync>);
                }
            }

            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Connection-time DNS resolver for static `servers.json` HTTP upstreams: permits loopback
/// (`127.0.0.1` / `::1` / `localhost`) while blocking cloud metadata and RFC 1918 LAN IPs.
#[derive(Debug, Clone, Copy, Default)]
pub struct StaticGatewayDnsResolver;

impl Resolve for StaticGatewayDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().trim_end_matches('.').to_string();
        Box::pin(async move {
            let lower = host.to_ascii_lowercase();
            if lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower == "metadata.goog"
            {
                return Err(Box::new(SecurityError::SsrfBlocked(host))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let addrs: Vec<SocketAddr> = tokio::task::spawn_blocking({
                let host_lookup = host.clone();
                move || (host_lookup.as_str(), 0u16).to_socket_addrs().map(|it| it.collect())
            })
            .await
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;

            if addrs.is_empty() {
                return Err(Box::new(SecurityError::InvalidUrl(
                    "DNS resolution returned no addresses".to_string(),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            for addr in &addrs {
                if SecurityValidator::is_restricted_non_loopback_ip(addr.ip()) {
                    return Err(Box::new(SecurityError::SsrfBlocked(format!(
                        "{}: {}",
                        host,
                        addr.ip()
                    ))) as Box<dyn std::error::Error + Send + Sync>);
                }
            }

            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Streams an HTTP response body chunk-by-chunk up to `max_bytes`, aborting immediately if either
/// `Content-Length` or cumulative chunked transfer bytes exceed `max_bytes` (prevents OOM DoS).
pub async fn read_response_bytes_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(format!(
                "HTTP response Content-Length ({} bytes) exceeds {} byte limit",
                cl, max_bytes
            ));
        }
    }
    let initial_cap = resp
        .content_length()
        .map(|cl| (cl as usize).min(max_bytes).min(64 * 1024))
        .unwrap_or(8 * 1024);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading HTTP response chunk: {}", e))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "HTTP response body exceeded {} byte streaming cap",
                max_bytes
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}
