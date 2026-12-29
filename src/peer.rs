use std::net::IpAddr;
use std::str::FromStr;

use hyper::HeaderMap;

use crate::alert::Source;
use crate::trap::{Who, is_internal};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    bits: u8,
}

#[derive(Debug, thiserror::Error)]
#[error("{0:?} is not an address or a network like 10.0.0.0/8")]
pub struct CidrError(String);

impl FromStr for Cidr {
    type Err = CidrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || CidrError(text.to_owned());
        let (address, bits) = match text.split_once('/') {
            Some((address, bits)) => (address, Some(bits.parse::<u8>().map_err(|_| bad())?)),
            None => (text, None),
        };
        let network: IpAddr = address.parse().map_err(|_| bad())?;
        let widest = if network.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(widest);
        if bits > widest {
            return Err(bad());
        }
        Ok(Self { network, bits })
    }
}

impl Cidr {
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network.to_canonical(), address.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let bits = u32::from(self.bits).min(32);
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let bits = u32::from(self.bits).min(128);
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Proxies {
    pub trusted: Vec<Cidr>,
    pub header: Option<String>,
    pub marker: Option<String>,
}

impl Proxies {
    pub fn trusts(&self, address: IpAddr) -> bool {
        self.trusted.iter().any(|net| net.contains(address))
    }

    pub fn resolve(&self, peer: IpAddr, headers: &HeaderMap) -> Who {
        let strong_sign = ["cdn-loop", "cf-ray"]
            .iter()
            .any(|name| headers.contains_key(*name));
        let direct_cdn = strong_sign || headers.contains_key("via");
        let cdn_sign = direct_cdn;
        let direct = Who {
            address: peer,
            source: Source::Connection,
            doubt: self.trusts(peer) || is_internal(peer) || cdn_sign,
        };
        if !self.trusts(peer) {
            return direct;
        }
        let marked = self.marker.as_deref().is_none_or(|marker| {
            headers
                .get(FRONT_MARK)
                .and_then(|value| value.to_str().ok())
                == Some(marker)
        });
        let marked_by_us = marked && self.marker.is_some();
        let doubt = strong_sign || (cdn_sign && !marked_by_us) || !marked;
        if let Some(name) = &self.header {
            let values = headers.get_all(name.as_str());
            let mut seen = values.iter();
            if let (Some(value), None) = (seen.next(), seen.next()) {
                return match value
                    .to_str()
                    .ok()
                    .and_then(|text| parse_address(text.trim()))
                {
                    Some(address) => Who {
                        address,
                        source: Source::ForwardedFor,
                        doubt,
                    },
                    None => direct,
                };
            }
        }
        let mut chain = Vec::new();
        for value in headers.get_all("x-forwarded-for") {
            let Ok(text) = value.to_str() else {
                return direct;
            };
            chain.extend(text.split(',').map(str::trim));
        }
        for entry in chain.into_iter().rev() {
            let Some(address) = parse_address(entry) else {
                return direct;
            };
            if !self.trusts(address) {
                return Who {
                    address,
                    source: Source::ForwardedFor,
                    doubt,
                };
            }
        }
        direct
    }
}

pub const FRONT_MARK: &str = "x-gluepit-front";

fn parse_address(text: &str) -> Option<IpAddr> {
    if let Ok(address) = text.parse::<IpAddr>() {
        return Some(address);
    }
    if let Ok(socket) = text.parse::<std::net::SocketAddr>() {
        return Some(socket.ip());
    }
    text.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    fn proxies(trusted: &[&str], header: Option<&str>) -> Proxies {
        Proxies {
            trusted: trusted.iter().map(|text| text.parse().unwrap()).collect(),
            header: header.map(str::to_owned),
            marker: None,
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn networks_are_parsed_and_matched() {
        let net: Cidr = "10.1.0.0/16".parse().unwrap();
        assert!(net.contains(ip("10.1.200.3")) && !net.contains(ip("10.2.0.1")));
        assert!(net.contains(ip("::ffff:10.1.2.3")));
        assert!(!net.contains(ip("fe80::1")));
        let one: Cidr = "203.0.113.9".parse().unwrap();
        assert!(one.contains(ip("203.0.113.9")) && !one.contains(ip("203.0.113.8")));
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(ip("8.8.8.8")));
        let six: Cidr = "2001:db8::/32".parse().unwrap();
        assert!(six.contains(ip("2001:db8:ffff::1")) && !six.contains(ip("2001:db9::1")));
        for bad in ["", "10.0.0.0/33", "::/129", "abc", "10.0.0.0/x", "10.0.0/8"] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_forwarded_for_from_an_untrusted_peer_is_ignored() {
        let none = Proxies::default();
        let sent = headers(&[("x-forwarded-for", "203.0.113.50")]);
        let who = none.resolve(ip("198.51.100.4"), &sent);
        assert_eq!(
            (who.address, who.source, who.doubt),
            (ip("198.51.100.4"), Source::Connection, false)
        );
        let named = proxies(&["10.0.0.0/8"], None);
        let who = named.resolve(ip("198.51.100.4"), &sent);
        assert_eq!(who.address, ip("198.51.100.4"));
    }

    #[test]
    fn without_a_trusted_proxy_a_private_peer_is_in_doubt() {
        let none = Proxies::default();
        let who = none.resolve(ip("127.0.0.1"), &HeaderMap::new());
        assert!(who.doubt);
        let who = none.resolve(
            ip("172.18.0.2"),
            &headers(&[("x-forwarded-for", "203.0.113.50")]),
        );
        assert!(who.doubt && who.address == ip("172.18.0.2"));
    }

    #[test]
    fn the_chain_is_read_from_the_right_up_to_the_first_address_not_trusted() {
        let named = proxies(&["10.0.0.0/8", "192.0.2.1"], None);
        let sent = headers(&[("x-forwarded-for", "203.0.113.99, 203.0.113.50, 10.0.0.7")]);
        let who = named.resolve(ip("192.0.2.1"), &sent);
        assert_eq!(
            (who.address, who.source, who.doubt),
            (ip("203.0.113.50"), Source::ForwardedFor, false)
        );
        let split = headers(&[
            ("x-forwarded-for", "203.0.113.99"),
            ("x-forwarded-for", "203.0.113.50, 10.0.0.7"),
        ]);
        assert_eq!(
            named.resolve(ip("192.0.2.1"), &split).address,
            ip("203.0.113.50")
        );
        let ported = headers(&[("x-forwarded-for", "[2001:db8::5]:443")]);
        assert_eq!(
            named.resolve(ip("10.0.0.1"), &ported).address,
            ip("2001:db8::5")
        );
        let bracket = headers(&[("x-forwarded-for", "[2001:db8::6]")]);
        assert_eq!(
            named.resolve(ip("10.0.0.1"), &bracket).address,
            ip("2001:db8::6")
        );
    }

    #[test]
    fn a_broken_or_missing_chain_falls_back_to_the_proxy_and_says_so() {
        let named = proxies(&["10.0.0.0/8"], None);
        for sent in [
            HeaderMap::new(),
            headers(&[("x-forwarded-for", "garbage")]),
            headers(&[("x-forwarded-for", "203.0.113.5, unknown")]),
            headers(&[("x-forwarded-for", "10.0.0.2, 10.0.0.3")]),
        ] {
            let who = named.resolve(ip("10.0.0.1"), &sent);
            assert_eq!(
                (who.address, who.source, who.doubt),
                (ip("10.0.0.1"), Source::Connection, true)
            );
        }
    }

    #[test]
    fn a_named_header_is_used_only_from_a_trusted_peer() {
        let named = proxies(&["10.0.0.0/8"], Some("cf-connecting-ip"));
        let sent = headers(&[("cf-connecting-ip", "203.0.113.77")]);
        let who = named.resolve(ip("10.0.0.1"), &sent);
        assert_eq!(
            (who.address, who.source),
            (ip("203.0.113.77"), Source::ForwardedFor)
        );
        assert_eq!(
            named.resolve(ip("198.51.100.1"), &sent).address,
            ip("198.51.100.1")
        );
        let twice = headers(&[
            ("cf-connecting-ip", "203.0.113.77"),
            ("cf-connecting-ip", "203.0.113.78"),
        ]);
        assert_eq!(
            named.resolve(ip("10.0.0.1"), &twice).address,
            ip("10.0.0.1")
        );
        let junk = headers(&[("cf-connecting-ip", "nope")]);
        assert!(named.resolve(ip("10.0.0.1"), &junk).doubt);
        let fallback = headers(&[("x-forwarded-for", "203.0.113.80")]);
        assert_eq!(
            named.resolve(ip("10.0.0.1"), &fallback).address,
            ip("203.0.113.80")
        );
    }

    #[test]
    fn a_trusted_server_that_does_not_send_the_mark_may_not_set_the_address() {
        let mut named = proxies(&["10.0.0.0/8"], None);
        named.marker = Some("secret-mark".to_owned());
        let forged = headers(&[("x-forwarded-for", "8.8.8.8")]);
        let who = named.resolve(ip("10.0.0.1"), &forged);
        assert_eq!((who.address, who.doubt), (ip("8.8.8.8"), true));
        let wrong = headers(&[("x-forwarded-for", "8.8.8.8"), ("x-gluepit-front", "guess")]);
        assert!(named.resolve(ip("10.0.0.1"), &wrong).doubt);
        let marked = headers(&[
            ("x-forwarded-for", "203.0.113.4"),
            ("x-gluepit-front", "secret-mark"),
        ]);
        let who = named.resolve(ip("10.0.0.1"), &marked);
        assert_eq!((who.address, who.doubt), (ip("203.0.113.4"), false));
    }

    #[test]
    fn a_via_that_the_server_in_front_adds_itself_is_no_sign_when_the_mark_is_right() {
        let mut named = proxies(&["10.0.0.0/8"], None);
        named.marker = Some("secret-mark".to_owned());
        let honest = headers(&[
            ("x-forwarded-for", "203.0.113.4"),
            ("x-gluepit-front", "secret-mark"),
            ("via", "1.1 Caddy"),
        ]);
        assert!(!named.resolve(ip("10.0.0.1"), &honest).doubt);
        let cf = headers(&[
            ("x-forwarded-for", "203.0.113.4"),
            ("x-gluepit-front", "secret-mark"),
            ("cf-ray", "1"),
        ]);
        assert!(named.resolve(ip("10.0.0.1"), &cf).doubt);
        let unmarked = headers(&[("x-forwarded-for", "203.0.113.4"), ("via", "1.1 Caddy")]);
        assert!(named.resolve(ip("10.0.0.1"), &unmarked).doubt);
    }

    #[test]
    fn a_sign_of_a_cdn_makes_the_alert_careful() {
        let named = proxies(&["10.0.0.0/8"], None);
        for sign in ["cf-ray", "cdn-loop", "via"] {
            let sent = headers(&[("x-forwarded-for", "203.0.113.4"), (sign, "1")]);
            assert!(named.resolve(ip("10.0.0.1"), &sent).doubt, "{sign}");
            let direct = Proxies::default();
            assert!(
                direct
                    .resolve(ip("198.51.100.4"), &headers(&[(sign, "1")]))
                    .doubt,
                "{sign}"
            );
        }
        let plain = headers(&[("x-forwarded-for", "203.0.113.4")]);
        assert!(!named.resolve(ip("10.0.0.1"), &plain).doubt);
    }
}
