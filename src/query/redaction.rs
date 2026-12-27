//! Best-effort redaction for endpoints, URLs, frames, and events. Redaction
//! replaces endpoint tokens with `redacted:<class>`; it is best-effort and not
//! a guarantee of anonymity.

use crate::model::{Event, EvidenceItem, Frame, ProcFrame};

/// Classify an endpoint (`addr:port` or `[v6]:port`) without exposing it.
pub fn endpoint_class(ep: &str) -> &'static str {
    let ep = ep.trim();
    let host = if let Some(rest) = ep.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if ep.parse::<std::net::Ipv6Addr>().is_ok() || ep.parse::<std::net::Ipv4Addr>().is_ok() {
        ep
    } else {
        ep.rsplit_once(':').map(|(h, _)| h).unwrap_or(ep)
    };
    let host = host.trim();
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        let o = v4.octets();
        return if v4.is_loopback() {
            "loopback"
        } else if o == [0, 0, 0, 0] {
            "unspecified"
        } else if v4.is_private() {
            "private"
        } else if v4.is_link_local() {
            "link_local"
        } else if v4.is_multicast() {
            "multicast"
        } else {
            "public"
        };
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        // `::ffff:a.b.c.d` is the IPv4 address a.b.c.d on a dual-stack socket.
        if let Some(v4) = v6.to_ipv4_mapped() {
            return endpoint_class(&v4.to_string());
        }
        let s = v6.segments();
        return if v6.is_loopback() {
            "loopback"
        } else if v6.is_unspecified() {
            "unspecified"
        } else if (s[0] & 0xfe00) == 0xfc00 {
            "private"
        } else if (s[0] & 0xffc0) == 0xfe80 {
            "link_local"
        } else if v6.is_multicast() {
            "multicast"
        } else {
            "public"
        };
    }
    "hostname_or_unknown"
}

pub fn redact_endpoint(ep: &str) -> String {
    format!("redacted:{}", endpoint_class(ep))
}

fn redact_vec(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = v.iter().map(|e| redact_endpoint(e)).collect();
    out.sort();
    out.dedup();
    out
}

pub fn redact_frame(f: &Frame) -> Frame {
    Frame {
        ifaces: f.ifaces.clone(),
        procs: f
            .procs
            .iter()
            .map(|p| ProcFrame {
                remotes: redact_vec(&p.remotes),
                connecting_remotes: redact_vec(&p.connecting_remotes),
                listeners: redact_vec(&p.listeners),
                transient_udp_endpoints: redact_vec(&p.transient_udp_endpoints),
                ..p.clone()
            })
            .collect(),
        ..f.clone()
    }
}

fn is_port(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.parse::<u16>().is_ok()
}

fn looks_like_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.chars().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return false;
    }
    if host != "localhost" && !host.contains('.') {
        return false;
    }
    host.split('.')
        .all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'))
}

fn url_class(s: &str) -> Option<&'static str> {
    let scheme_end = s.find("://")?;
    let scheme = &s[..scheme_end];
    let mut chars = scheme.chars();
    if !chars.next()?.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let rest = &s[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }
    let host = if let Some(bracket_rest) = host_port.strip_prefix('[') {
        match bracket_rest.split_once(']') {
            Some((host, _)) => host,
            // Malformed bracketed host: still redact the URL.
            None => return Some("hostname_or_unknown"),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') && is_port(port) => host,
            Some((host, _)) if !host.contains(':') => host,
            _ => host_port,
        }
    };
    if host.is_empty() {
        Some("hostname_or_unknown")
    } else {
        Some(endpoint_class(host))
    }
}

/// Redact URL tokens as a whole before the generic token scanner. This keeps
/// punctuation, query strings, malformed ports, and non-ASCII hostnames inside
/// the redacted span until the next delimiter.
fn redact_urls(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("://") {
        let marker = pos + rel;
        let mut scheme_start = marker;
        while scheme_start > pos {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let scheme = &text[scheme_start..marker];
        let valid_scheme = scheme
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .skip(1)
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if !valid_scheme {
            out.push_str(&text[pos..marker + 3]);
            pos = marker + 3;
            continue;
        }
        let rest_start = marker + 3;
        let mut raw_end = text.len();
        for (i, c) in text[rest_start..].char_indices() {
            if c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '<' | '>' | '`') {
                raw_end = rest_start + i;
                break;
            }
        }
        let mut cand_end = raw_end;
        while let Some(ch) = text[scheme_start..cand_end].chars().next_back() {
            let trim = matches!(
                ch,
                '.' | ',' | ';' | ':' | '!' | '?' | ')' | '}' | '"' | '\''
            ) || (ch == ']' && !text[scheme_start..cand_end].contains('['));
            if !trim {
                break;
            }
            cand_end -= ch.len_utf8();
        }
        let cand = &text[scheme_start..cand_end];
        if let Some(class) = url_class(cand) {
            out.push_str(&text[pos..scheme_start]);
            out.push_str("redacted:");
            out.push_str(class);
            out.push_str(&text[cand_end..raw_end]);
            pos = raw_end;
        } else {
            out.push_str(&text[pos..raw_end]);
            pos = raw_end;
        }
    }
    out.push_str(&text[pos..]);
    out
}

/// Return the token if it is a bare IP or `addr:port` endpoint. Single-label
/// hostnames without a dotted name are not classified to avoid corrupting
/// prose such as `pid:123`.
fn endpoint_token(s: &str) -> Option<&str> {
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        if is_port(port) && host.parse::<std::net::Ipv6Addr>().is_ok() {
            return Some(s);
        }
        return None;
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() || s.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(s);
    }
    let (host, port) = s.rsplit_once(':')?;
    if !is_port(port) {
        return None;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() || looks_like_hostname(host) {
        Some(s)
    } else {
        None
    }
}

/// Redact endpoint-looking tokens without relying on evidence labels. This
/// covers prose and new event types that use unknown labels.
pub fn redact_endpoint_tokens(text: &str) -> String {
    let text = redact_urls(text);
    let mut out = String::with_capacity(text.len());
    for part in text.split_inclusive(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '=')) {
        let kept =
            part.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '='));
        let (token, delim) = part.split_at(kept.len());
        let start = token
            .find(|c: char| !matches!(c, '(' | '{' | '"' | '\''))
            .unwrap_or(token.len());
        let tail = &token[start..];
        let cand_len = tail.trim_end_matches([')', '}', '"', '\'', '.', ':']).len();
        if cand_len > 0 {
            let cand_end = start + cand_len;
            let cand = &token[start..cand_end];
            if endpoint_token(cand).is_some() {
                out.push_str(&token[..start]);
                out.push_str(&redact_endpoint(cand));
                out.push_str(&token[cand_end..]);
                out.push_str(delim);
                continue;
            }
        }
        out.push_str(part);
    }
    out
}

pub fn redact_event(ev: &Event) -> Event {
    let evidence = ev
        .evidence
        .iter()
        .map(|e| EvidenceItem {
            label: e.label.clone(),
            value: redact_endpoint_tokens(&e.value),
        })
        .collect();
    Event {
        title: redact_endpoint_tokens(&ev.title),
        explanation: redact_endpoint_tokens(&ev.explanation),
        evidence,
        ..ev.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_endpoint_list_survives_frame_redaction() {
        let raw = vec!["203.0.113.7:4444".to_string()];
        let frame = Frame {
            procs: vec![ProcFrame {
                remotes: raw.clone(),
                connecting_remotes: raw.clone(),
                listeners: raw.clone(),
                transient_udp_endpoints: raw,
                ..Default::default()
            }],
            ts_ms: 1,
            ifaces: vec![],
            sockets_total: 0,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
            pids_truncated: false,
        };
        let json = serde_json::to_string(&redact_frame(&frame)).unwrap();
        assert!(!json.contains("203.0.113.7"), "{json}");
    }
}
