use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

use super::error::SourceError;

#[derive(Debug, Clone)]
pub struct AllowedTarget {
    pub host: String,
    pub path_prefix: String,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub targets: Vec<AllowedTarget>,
}

impl Policy {
    pub fn authorize(&self, url: &Url) -> Result<(), SourceError> {
        if url.scheme() != "https" {
            return Err(SourceError::Denied("nur HTTPS".into()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(SourceError::Denied("Zugangsdaten in der URL".into()));
        }
        if let Some(port) = url.port() {
            if port != 443 {
                return Err(SourceError::Denied(format!("Port {port}")));
            }
        }
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            return Err(SourceError::Denied(
                "Host muss ein konfigurierter Name sein".into(),
            ));
        }
        let path = url.path();
        if path.split('/').any(|part| part == "..") {
            return Err(SourceError::Denied("Pfad".into()));
        }
        let ok = self.targets.iter().any(|target| {
            host == target.host.to_ascii_lowercase() && path_allowed(path, &target.path_prefix)
        });
        if ok {
            Ok(())
        } else {
            Err(SourceError::Denied(format!("{host}{path}")))
        }
    }
}

pub fn path_allowed(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

pub fn is_globally_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let segments = v6.segments();
            let first = segments[0];
            if (first & 0xfe00) == 0xfc00 {
                return false;
            }
            if (first & 0xffc0) == 0xfe80 {
                return false;
            }
            if first == 0x2001 && segments[1] == 0x0db8 {
                return false;
            }
            true
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    if octets[0] == 0 || octets[0] >= 224 {
        return false;
    }
    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        return false;
    }
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return false;
    }
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return false;
    }
    let _ = Ipv6Addr::UNSPECIFIED;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            targets: vec![AllowedTarget {
                host: "www.postgresql.org".into(),
                path_prefix: "/support/security/".into(),
            }],
        }
    }

    #[test]
    fn rejects_private_and_unlisted_hosts() {
        let policy = policy();
        let blocked = [
            "http://www.postgresql.org/support/security/CVE-2024-10976/",
            "https://www.postgresql.org:8443/support/security/CVE-2024-10976/",
            "https://evil.example/support/security/CVE-2024-10976/",
            "https://169.254.169.254/latest",
            "https://www.postgresql.org/download/",
        ];
        for raw in blocked {
            let url = Url::parse(raw).unwrap();
            assert!(policy.authorize(&url).is_err(), "{raw}");
        }
        let ok = Url::parse("https://www.postgresql.org/support/security/CVE-2024-10976").unwrap();
        assert!(policy.authorize(&ok).is_ok());
    }

    #[test]
    fn public_address_check() {
        assert!(!is_globally_routable("127.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable("10.1.2.3".parse().unwrap()));
        assert!(!is_globally_routable("192.168.1.1".parse().unwrap()));
        assert!(!is_globally_routable("169.254.1.1".parse().unwrap()));
        assert!(!is_globally_routable("100.64.0.1".parse().unwrap()));
        assert!(is_globally_routable("8.8.8.8".parse().unwrap()));
        assert!(!is_globally_routable("::1".parse().unwrap()));
    }
}
