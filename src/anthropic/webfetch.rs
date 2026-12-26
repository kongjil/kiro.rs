//! `web_fetch` 服务端工具
//!
//! Anthropic 的 `web_fetch_*` 工具由服务端抓取 URL，把正文作为 document 块返回。
//! Kiro 没有这个能力，原样转发只会得到一个没人执行的空调用，所以代理自己实现：
//! 抓取、转成纯文本，以 `server_tool_use` + `web_fetch_tool_result` 呈现给客户端，
//! 并以 `tool_result` 的形式回喂给模型。
//!
//! 抓取目标是模型给出的任意 URL，属于不可信输入，因此：
//! - 只允许 http / https；
//! - 目标主机解析后落在回环、私网、链路本地、ULA 或云元数据网段一律拒绝；
//! - 重定向手动跟随，每一跳重新校验；
//! - 响应体与正文都有上限，避免被超大文件拖死。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(test)]
use std::net::ToSocketAddrs;
use std::time::Duration;

use serde_json::{Value, json};

use super::stream::CompletedToolUse;

/// 单次抓取最多读取的响应体字节数。
const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
/// 单张直链图片最多允许下载的字节数（20 MiB）。
const MAX_IMAGE_BYTES: usize = 20 * 1024 * 1024;
/// 单次请求最多允许解析下载的直链图片数量。
const MAX_URL_IMAGES_PER_REQUEST: usize = 32;
/// 单次请求所有直链图片累计允许下载的最大原始字节数（64 MiB）。
const MAX_TOTAL_URL_IMAGE_BYTES_PER_REQUEST: usize = 64 * 1024 * 1024;
/// 回喂给模型 / 返回给客户端的正文上限（字符）。
const MAX_TEXT_CHARS: usize = 100_000;
/// 最多跟随的重定向次数。
const MAX_REDIRECTS: usize = 5;
/// 初始 URL 及每一跳重定向目标 URL 的最大字节长度。
const MAX_URL_LEN: usize = 8192;
const REQUEST_TIMEOUT_SECS: u64 = 30;
/// 单跳 DNS 解析超时，防止异常 DNS 服务器无限阻塞工作线程。
const DNS_LOOKUP_TIMEOUT_SECS: u64 = 10;
const USER_AGENT: &str = "kiro-rs-webfetch/1.0";

/// 是否是 Anthropic 原生的 web_fetch 工具（`web_fetch_20250910` 等）。
///
/// 与 web_search 一样按前缀匹配，后续版本号无需改代码。
pub(crate) fn is_native_web_fetch_tool(t: &super::types::Tool) -> bool {
    t.name == "web_fetch"
        && t.tool_type
            .as_deref()
            .is_some_and(|typ| typ.starts_with("web_fetch_"))
}

/// 单次请求中 `web_fetch` 工具的运行策略（来自请求 `tools` 列表里的配置项）。
#[derive(Debug, Clone, Default)]
pub(crate) struct WebFetchPolicy {
    pub max_uses: Option<usize>,
    pub allowed_domains: Option<Vec<String>>,
    pub blocked_domains: Option<Vec<String>>,
    pub citations_enabled: bool,
    pub max_content_tokens: Option<usize>,
}

impl WebFetchPolicy {
    pub(crate) fn from_tools(tools: Option<&[super::types::Tool]>) -> Self {
        let Some(tool) = tools.and_then(|ts| ts.iter().find(|t| is_native_web_fetch_tool(t)))
        else {
            return Self::default();
        };
        Self {
            max_uses: tool.max_uses.filter(|&n| n > 0).map(|n| n as usize),
            allowed_domains: tool.allowed_domains.clone(),
            blocked_domains: tool.blocked_domains.clone(),
            citations_enabled: tool.citations.as_ref().is_some_and(|c| c.enabled),
            max_content_tokens: tool
                .max_content_tokens
                .filter(|&n| n > 0)
                .map(|n| n as usize),
        }
    }

    fn max_text_chars(&self) -> usize {
        match self.max_content_tokens {
            Some(tokens) => tokens.saturating_mul(4).clamp(256, MAX_TEXT_CHARS),
            None => MAX_TEXT_CHARS,
        }
    }
}

/// 将域名黑白名单说明补充进发给上游模型的 `web_fetch` 描述。
pub(crate) fn enrich_web_fetch_description(
    tool: &super::types::Tool,
    mut base: String,
) -> String {
    if let Some(allowed) = tool.allowed_domains.as_ref() {
        let list: Vec<&str> = allowed
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            base.push_str(&format!(
                " Only URLs on these domains (and their subdomains) may be fetched: {}.",
                list.join(", ")
            ));
        }
    }
    if let Some(blocked) = tool.blocked_domains.as_ref() {
        let list: Vec<&str> = blocked
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            base.push_str(&format!(
                " URLs on these domains (and their subdomains) are blocked: {}.",
                list.join(", ")
            ));
        }
    }
    base
}

/// 抓取结果。失败不抛错——一个抓不到的页面不该让整个请求失败。
#[derive(Debug, Clone)]
pub(crate) enum FetchOutcome {
    Fetched {
        url: String,
        media_type: String,
        text: String,
        truncated: bool,
        citations_enabled: bool,
    },
    Failed {
        url: String,
        error_code: &'static str,
    },
}

impl FetchOutcome {
    /// 回喂给模型的 `tool_result` 文本。
    pub(crate) fn model_content(&self) -> String {
        match self {
            Self::Fetched {
                url,
                media_type,
                text,
                truncated,
                ..
            } => {
                let mut out = format!("Contents of {url} ({media_type}):\n\n{text}");
                if *truncated {
                    out.push_str(
                        "\n\n[content truncated: the page is longer than the fetch limit]",
                    );
                }
                out
            }
            Self::Failed { url, error_code } => {
                if *error_code == "max_uses_exceeded" {
                    format!(
                        "Web fetch limit reached ({error_code}); {url} was not fetched. \
                         Do not call web_fetch again; answer with the information you already have."
                    )
                } else {
                    format!(
                        "Web fetch for {url} failed ({error_code}). \
                         Continue without it and tell the user the page could not be fetched."
                    )
                }
            }
        }
    }

    /// 呈现给客户端的 `web_fetch_tool_result.content`（对齐官方 `WebFetchResultBlock` / `WebFetchToolResultErrorBlock`）。
    pub(crate) fn client_block(&self) -> Value {
        match self {
            Self::Fetched {
                url,
                media_type,
                text,
                truncated,
                citations_enabled,
            } => json!({
                "type": "web_fetch_result",
                "url": url,
                "retrieved_at": chrono::Utc::now().to_rfc3339(),
                "content": {
                    "type": "document",
                    "source": { "type": "text", "media_type": "text/plain", "data": text },
                    "title": null,
                    "citations": { "enabled": citations_enabled },
                    "truncated": truncated,
                    "media_type": media_type
                }
            }),
            Self::Failed { error_code, .. } => json!({
                "type": "web_fetch_tool_result_error",
                "error_code": error_code
            }),
        }
    }

    pub(crate) fn is_error(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }
}

/// 从工具调用里取 URL。
pub(crate) fn tool_url(tu: &CompletedToolUse) -> Option<String> {
    tu.input
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// 按默认策略执行一次抓取（供无附加策略场景与单测使用）。
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn fetch(tool_use: &CompletedToolUse) -> FetchOutcome {
    fetch_with_policy(tool_use, &WebFetchPolicy::default()).await
}

/// 按给定 [`WebFetchPolicy`] 执行一次抓取。
pub(crate) async fn fetch_with_policy(
    tool_use: &CompletedToolUse,
    policy: &WebFetchPolicy,
) -> FetchOutcome {
    let Some(raw_url) = tool_url(tool_use) else {
        tracing::warn!(tool_use_id = %tool_use.id, "web_fetch input has no url");
        return FetchOutcome::Failed {
            url: String::new(),
            error_code: "invalid_tool_input",
        };
    };

    match fetch_text(&raw_url, policy).await {
        Ok((url, media_type, text, truncated)) => FetchOutcome::Fetched {
            url,
            media_type,
            text,
            truncated,
            citations_enabled: policy.citations_enabled,
        },
        Err(code) => {
            tracing::warn!(url = %raw_url, error_code = code, "web_fetch failed");
            FetchOutcome::Failed {
                url: raw_url,
                error_code: code,
            }
        }
    }
}

async fn fetch_text(
    raw_url: &str,
    policy: &WebFetchPolicy,
) -> Result<(String, String, String, bool), &'static str> {
    fetch_text_with_options(raw_url, policy, false).await
}

async fn fetch_text_with_options(
    raw_url: &str,
    policy: &WebFetchPolicy,
    allow_loopback: bool,
) -> Result<(String, String, String, bool), &'static str> {
    if raw_url.len() > MAX_URL_LEN {
        return Err("url_too_long");
    }

    let mut current = normalize_url(raw_url)?;

    let mut hops = 0usize;
    let (final_url, response) = loop {
        if !super::websearch::is_url_allowed_by_domain_policy(
            &current,
            policy.allowed_domains.as_deref(),
            policy.blocked_domains.as_deref(),
        ) {
            return Err("url_not_allowed");
        }
        let hop = resolve_and_check_hop(&current, allow_loopback)
            .await
            .map_err(|_| "url_not_accessible")?;
        let client = build_pinned_client(
            Duration::from_secs(REQUEST_TIMEOUT_SECS),
            hop.pinned_domain.as_ref(),
        )
        .map_err(|_| "unavailable")?;
        let response = client
            .get(hop.url.clone())
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .send()
            .await
            .map_err(|_| "url_not_accessible")?;

        if !is_redirect_status(response.status()) {
            break (hop.url, response);
        }
        if hops >= MAX_REDIRECTS {
            return Err("url_not_accessible");
        }
        hops += 1;
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or("url_not_accessible")?;
        current = resolve_redirect_url(&hop.url, location)
            .map_err(|_| "url_not_accessible")?
            .to_string();
        if current.len() > MAX_URL_LEN {
            return Err("url_too_long");
        }
    };

    if !response.status().is_success() {
        return Err("url_not_accessible");
    }

    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("text/html")
        .to_ascii_lowercase();
    let is_pdf = content_type.contains("pdf");
    let is_text = content_type.starts_with("text/")
        || content_type.contains("json")
        || content_type.contains("xml")
        || content_type.contains("javascript");
    if !is_text && !is_pdf {
        return Err("unsupported_content_type");
    }

    let mut body = Vec::new();
    let mut response = response;
    let mut truncated_by_size = false;
    while let Some(chunk) = response.chunk().await.map_err(|_| "url_not_accessible")? {
        let remaining = MAX_BODY_BYTES.saturating_sub(body.len());
        if chunk.len() > remaining {
            body.extend_from_slice(&chunk[..remaining]);
            truncated_by_size = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }

    let text = if is_pdf {
        super::pdf_text::extract_pdf_text(&body).ok_or("unavailable")?
    } else if content_type.contains("html") {
        html_to_text(&String::from_utf8_lossy(&body))
    } else {
        String::from_utf8_lossy(&body).into_owned()
    };

    let (text, truncated_by_chars) = truncate_chars(text, policy.max_text_chars());
    Ok((
        final_url.to_string(),
        content_type,
        text,
        truncated_by_size || truncated_by_chars,
    ))
}

fn normalize_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("url_not_accessible");
    }
    if trimmed
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        return Ok(trimmed.to_string());
    }
    if trimmed.contains("://") {
        return Err("url_not_accessible");
    }
    // 拦截无 `://` 的非 HTTP URI 协议（如 `javascript:`、`data:`、`file:/etc/passwd`、`about:blank`），
    // 同时放行 `localhost:8080/path`、`example.com:8080/path`、`example.com/a:b` 等无协议头主机写法。
    if let Some((prefix, rest)) = trimmed.split_once(':') {
        let looks_like_scheme = !prefix.is_empty()
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-'));
        let looks_like_port = rest
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if looks_like_scheme && !looks_like_port {
            return Err("url_not_accessible");
        }
    }
    // 没写协议的按 https 处理
    Ok(format!("https://{trimmed}"))
}

enum ParsedHost<'a> {
    Ip(IpAddr),
    Domain(&'a str),
}

/// 从 `reqwest::Url` 提取规范化主机（正确识别带方括号的 IPv6 字面量如 `http://[::1]:8080/`）。
fn extract_url_host(parsed: &reqwest::Url) -> Option<ParsedHost<'_>> {
    if let Some(domain) = parsed.domain() {
        if domain.is_empty() {
            return None;
        }
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Some(ParsedHost::Ip(ip));
        }
        return Some(ParsedHost::Domain(domain));
    }
    let host_str = parsed.host_str()?;
    if let Some(v6_str) = host_str.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let v6 = v6_str.parse::<Ipv6Addr>().ok()?;
        return Some(ParsedHost::Ip(IpAddr::V6(v6)));
    }
    if let Ok(ip) = host_str.parse::<IpAddr>() {
        return Some(ParsedHost::Ip(ip));
    }
    None
}

fn is_redirect_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedirectError {
    InvalidLocation,
    SchemeDowngrade,
    UnsupportedScheme,
}

fn resolve_redirect_url(
    current: &reqwest::Url,
    location: &str,
) -> Result<reqwest::Url, RedirectError> {
    let next = current
        .join(location)
        .map_err(|_| RedirectError::InvalidLocation)?;
    match next.scheme() {
        "http" | "https" => {}
        _ => return Err(RedirectError::UnsupportedScheme),
    }
    if current.scheme() == "https" && next.scheme() != "https" {
        return Err(RedirectError::SchemeDowngrade);
    }
    Ok(next)
}

struct ValidatedHop {
    url: reqwest::Url,
    pinned_domain: Option<(String, Vec<SocketAddr>)>,
}

enum HopCheckError {
    InvalidUrl,
    UnsupportedScheme,
    MissingHost,
    DnsFailed,
    DisallowedAddress,
}

async fn resolve_and_check_hop(
    url: &str,
    allow_loopback: bool,
) -> Result<ValidatedHop, HopCheckError> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| HopCheckError::InvalidUrl)?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err(HopCheckError::UnsupportedScheme),
    }

    let is_disallowed = |ip: IpAddr| {
        if allow_loopback && ip.is_loopback() {
            false
        } else {
            is_blocked_ip(ip)
        }
    };

    match extract_url_host(&parsed).ok_or(HopCheckError::MissingHost)? {
        ParsedHost::Ip(ip) => {
            if is_disallowed(ip) {
                return Err(HopCheckError::DisallowedAddress);
            }
            Ok(ValidatedHop {
                url: parsed,
                pinned_domain: None,
            })
        }
        ParsedHost::Domain(domain) => {
            let domain_owned = domain.to_string();
            let port = parsed.port_or_known_default().unwrap_or(443);
            let resolved = tokio::time::timeout(
                Duration::from_secs(DNS_LOOKUP_TIMEOUT_SECS),
                tokio::net::lookup_host((domain_owned.as_str(), port)),
            )
            .await
            .map_err(|_| HopCheckError::DnsFailed)?
            .map_err(|_| HopCheckError::DnsFailed)?;
            let mut checked_addrs = Vec::new();
            for addr in resolved {
                if is_disallowed(addr.ip()) {
                    return Err(HopCheckError::DisallowedAddress);
                }
                checked_addrs.push(addr);
            }
            if checked_addrs.is_empty() {
                return Err(HopCheckError::DnsFailed);
            }
            Ok(ValidatedHop {
                url: parsed,
                pinned_domain: Some((domain_owned, checked_addrs)),
            })
        }
    }
}

fn build_pinned_client(
    timeout: Duration,
    pinned_domain: Option<&(String, Vec<SocketAddr>)>,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy()
        // 重定向自己跟随：每一跳都要重新做域名策略、降级检查与 DNS 钉扎校验。
        .redirect(reqwest::redirect::Policy::none());
    if let Some((domain, addrs)) = pinned_domain {
        builder = builder.resolve_to_addrs(domain, addrs);
        if let Some(stripped) = domain.strip_suffix('.')
            && !stripped.is_empty()
        {
            builder = builder.resolve_to_addrs(stripped, addrs);
        }
    }
    builder.build()
}

/// 同步解析并校验目标（供同步单测使用）：只允许 http/https，且解析结果不得落在内网。
#[cfg(test)]
fn parse_and_check(url: &str) -> Result<reqwest::Url, &'static str> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "url_not_accessible")?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err("url_not_accessible"),
    }
    match extract_url_host(&parsed).ok_or("url_not_accessible")? {
        ParsedHost::Ip(ip) => {
            if is_blocked_ip(ip) {
                Err("url_not_accessible")
            } else {
                Ok(parsed)
            }
        }
        ParsedHost::Domain(domain) => {
            let port = parsed.port_or_known_default().unwrap_or(443);
            let mut resolved = false;
            for addr in (domain, port)
                .to_socket_addrs()
                .map_err(|_| "url_not_accessible")?
            {
                resolved = true;
                if is_blocked_ip(addr.ip()) {
                    return Err("url_not_accessible");
                }
            }
            if !resolved {
                return Err("url_not_accessible");
            }
            Ok(parsed)
        }
    }
}

/// 回环、私网、链路本地、ULA、组播、保留段、NAT64/6to4/v4-compat 与云元数据网段一律拒绝。
fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_v4(mapped);
            }
            let seg = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 与 local-use 64:ff9b:1::/48
            let is_nat64_wkp =
                seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0];
            let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
            // 6to4 2002::/16（内嵌任意 IPv4）
            let is_6to4 = seg[0] == 0x2002;
            // Teredo 2001:0000::/32（内嵌任意 IPv4）
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
            // 文档保留段 2001:db8::/32（与 IPv4 is_documentation 对齐）
            let is_v6_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
            // 已废弃的站点本地段 fec0::/10
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            // IPv4-translated ::ffff:0:0/96（SIIT）
            let is_v4_translated = seg[0..4] == [0; 4] && seg[4] == 0xffff && seg[5] == 0;
            // Discard-only 100::/64（RFC 6666）
            let is_discard = seg[0] == 0x0100 && seg[1..4] == [0; 3];
            // 已废弃的 IPv4-compatible ::/96（含 :: 与 ::1）
            let is_v4_compat = seg[0..6] == [0; 6];

            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 链路本地
                || is_nat64_wkp
                || is_nat64_local
                || is_6to4
                || is_teredo
                || is_v6_doc
                || is_site_local
                || is_v4_translated
                || is_discard
                || is_v4_compat
        }
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || a == 0
        // 192.0.0.0/24：IETF 协议保留段（RFC 6890）
        || (a == 192 && b == 0 && c == 0)
        // 240.0.0.0/4：Class E 保留网段
        || a >= 240
        // 100.64.0.0/10：运营商级 NAT，常被用作内网跳板
        || (a == 100 && (64..128).contains(&b))
        // 198.18.0.0/15：基准测试保留网段（RFC 2544 / RFC 6890）
        || (a == 198 && (b & 0xfe) == 18)
}

fn starts_with_ignore_ascii_case(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn find_bytes_ignore_ascii_case(haystack: &[u8], closing: &[u8]) -> Option<usize> {
    haystack
        .windows(closing.len())
        .position(|w| w.eq_ignore_ascii_case(closing))
}

/// 查找 HTML 闭合标签（如 `</script>` 或带空白的 `</script >` / `</script\n>`），返回闭合 `>` 之后的字节偏移。
fn find_closing_tag_end(haystack: &[u8], closing_prefix: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    while offset + closing_prefix.len() <= haystack.len() {
        let rel = find_bytes_ignore_ascii_case(&haystack[offset..], closing_prefix)?;
        let tag_start = offset + rel;
        let after_name = tag_start + closing_prefix.len();
        let next = haystack.get(after_name).copied();
        if matches!(next, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')) {
            if let Some(gt_rel) = haystack[after_name..].iter().position(|&b| b == b'>') {
                return Some(after_name + gt_rel + 1);
            }
            return None;
        }
        offset = after_name;
    }
    None
}

/// 极简 HTML 转文本：去掉脚本 / 样式 / 注释与标签，压缩空白，还原常见实体。
///
/// 全程基于原始字节切片与 ASCII 大小写不敏感窗口匹配，零临时堆分配，避免在多字节 CJK
/// 文本上退化为 `O(N^2)` 拷贝风暴。
fn html_to_text(html: &str) -> String {
    const SKIP_SECTIONS: &[(&[u8], &[u8])] = &[
        (b"<script", b"</script"),
        (b"<style", b"</style"),
        (b"<noscript", b"</noscript"),
    ];
    const BLOCK_TAGS: &[&[u8]] = &[
        b"<br", b"<p", b"<div", b"<li", b"<tr", b"<h1", b"<h2", b"<h3", b"<h4", b"<h5", b"<h6",
        b"</p", b"</div", b"</li", b"</tr", b"</h1", b"</h2", b"</h3", b"</h4", b"</h5", b"</h6",
    ];

    let mut out = String::with_capacity(html.len() / 2);
    let mut index = 0usize;

    while index < html.len() {
        let rest = &html[index..];
        let rest_bytes = rest.as_bytes();

        if rest_bytes[0] == b'<' {
            let head = &rest_bytes[..rest_bytes.len().min(16)];

            if starts_with_ignore_ascii_case(head, b"<!--") {
                let consumed = find_bytes_ignore_ascii_case(&rest_bytes[4..], b"-->")
                    .map(|pos| 4 + pos + 3)
                    .unwrap_or(rest_bytes.len());
                index += consumed;
                out.push(' ');
                continue;
            }

            // 整段跳过的内容：脚本、样式、noscript
            let skip_to = SKIP_SECTIONS
                .iter()
                .find(|(open, _)| {
                    starts_with_ignore_ascii_case(head, open)
                        && head
                            .get(open.len())
                            .is_none_or(|b| !b.is_ascii_alphanumeric())
                })
                .map(|(_, closing)| *closing);
            if let Some(closing_prefix) = skip_to {
                let consumed = find_closing_tag_end(rest_bytes, closing_prefix)
                    .unwrap_or(rest_bytes.len());
                index += consumed;
                out.push(' ');
                continue;
            }

            let is_block = BLOCK_TAGS.iter().any(|tag| {
                starts_with_ignore_ascii_case(head, tag)
                    && head
                        .get(tag.len())
                        .is_none_or(|b| !b.is_ascii_alphanumeric())
            });
            let tag_end = rest_bytes
                .iter()
                .position(|&b| b == b'>')
                .map(|pos| pos + 1)
                .unwrap_or(rest_bytes.len());
            index += tag_end;
            out.push(if is_block { '\n' } else { ' ' });
            continue;
        }

        // 实体：仅在最多前 12 字节内查找 `;`，保持严格 O(N)
        if rest_bytes[0] == b'&'
            && let Some(end) = rest_bytes[..rest_bytes.len().min(12)]
                .iter()
                .position(|&b| b == b';')
                .filter(|&pos| pos <= 10)
            && let Some(ch) = decode_entity(&rest[1..end])
        {
            out.push(ch);
            index += end + 1;
            continue;
        }

        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        index += ch.len_utf8();
    }

    collapse_whitespace(&out)
}

fn decode_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" | "#39" => Some('\''),
        "nbsp" => Some(' '),
        other => other
            .strip_prefix('#')
            .and_then(|num| match num.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => num.parse::<u32>().ok(),
            })
            .and_then(char::from_u32),
    }
}

fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank_lines = 0;
    for line in text.lines() {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            blank_lines += 1;
            if blank_lines > 1 {
                continue;
            }
        } else {
            blank_lines = 0;
        }
        out.push_str(&line);
        out.push('\n');
    }
    out.trim().to_string()
}

fn truncate_chars(text: String, limit: usize) -> (String, bool) {
    if text.chars().count() <= limit {
        return (text, false);
    }
    (text.chars().take(limit).collect(), true)
}

fn detect_supported_image_media_type(bytes: &[u8], content_type_hdr: Option<&str>) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    let ct = content_type_hdr?
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match ct.as_str() {
        "image/jpeg" | "image/jpg" => Some("image/jpeg"),
        "image/png" => Some("image/png"),
        "image/gif" => Some("image/gif"),
        "image/webp" => Some("image/webp"),
        _ => None,
    }
}

fn map_image_hop_error(err: HopCheckError) -> String {
    match err {
        HopCheckError::InvalidUrl => {
            "Invalid image URL: must be a valid http or https URL".to_string()
        }
        HopCheckError::UnsupportedScheme => {
            "Invalid image URL: scheme must be http or https".to_string()
        }
        HopCheckError::MissingHost => "Invalid image URL: missing host".to_string(),
        HopCheckError::DnsFailed => {
            "Unable to download image from URL: DNS resolution failed".to_string()
        }
        HopCheckError::DisallowedAddress => {
            "Unable to download image from URL: target address is not allowed".to_string()
        }
    }
}

async fn fetch_image_as_base64_with_policy(
    raw_url: &str,
    allow_loopback: bool,
    total_downloaded_bytes: &mut usize,
) -> Result<(String, String), String> {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("image.source.url must not be empty".to_string());
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err("image.source.url exceeds maximum length".to_string());
    }

    let mut current = trimmed.to_string();
    let mut hops = 0usize;
    let mut response = loop {
        let hop = resolve_and_check_hop(&current, allow_loopback)
            .await
            .map_err(map_image_hop_error)?;
        let client = build_pinned_client(
            Duration::from_secs(20),
            hop.pinned_domain.as_ref(),
        )
        .map_err(|_| "Unable to initialize HTTP client for image download".to_string())?;
        let resp = client
            .get(hop.url.clone())
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .send()
            .await
            .map_err(|_| "Unable to download image from URL".to_string())?;
        if !is_redirect_status(resp.status()) {
            break resp;
        }
        if hops >= MAX_REDIRECTS {
            return Err("Unable to download image from URL: too many redirects".to_string());
        }
        hops += 1;
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| "Unable to download image from URL: invalid redirect".to_string())?;
        current = resolve_redirect_url(&hop.url, location)
            .map_err(|err| match err {
                RedirectError::SchemeDowngrade => {
                    "Unable to download image from URL: redirect from https to http is not allowed"
                        .to_string()
                }
                RedirectError::UnsupportedScheme => {
                    "Invalid image URL: scheme must be http or https".to_string()
                }
                RedirectError::InvalidLocation => {
                    "Unable to download image from URL: invalid redirect".to_string()
                }
            })?
            .to_string();
        if current.len() > MAX_URL_LEN {
            return Err("image.source.url exceeds maximum length".to_string());
        }
    };

    if !response.status().is_success() {
        return Err(format!(
            "Unable to download image from URL: upstream returned HTTP {}",
            response.status().as_u16()
        ));
    }

    let content_type_hdr = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Unable to read image body from URL".to_string())?
    {
        if body.len().saturating_add(chunk.len()) > MAX_IMAGE_BYTES {
            return Err("Image at URL exceeds maximum allowed size (20 MB)".to_string());
        }
        if total_downloaded_bytes
            .saturating_add(body.len())
            .saturating_add(chunk.len())
            > MAX_TOTAL_URL_IMAGE_BYTES_PER_REQUEST
        {
            return Err(
                "Total downloaded URL images in request exceed maximum allowed size (64 MiB)"
                    .to_string(),
            );
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err("Unable to download image from URL: response body is empty".to_string());
    }
    *total_downloaded_bytes = total_downloaded_bytes.saturating_add(body.len());

    let media_type = detect_supported_image_media_type(&body, content_type_hdr.as_deref())
        .ok_or_else(|| {
            "Unsupported image format at URL: only image/jpeg, image/png, image/gif, and image/webp are supported".to_string()
        })?;

    Ok((media_type.to_string(), STANDARD.encode(&body)))
}

fn is_url_image_block(block: &Value) -> bool {
    block.get("type").and_then(Value::as_str) == Some("image")
        && block.pointer("/source/type").and_then(Value::as_str) == Some("url")
}

async fn resolve_url_image_block(
    block: &mut Value,
    allow_loopback: bool,
    total_downloaded_bytes: &mut usize,
) -> Result<(), super::types::ErrorResponse> {
    if !is_url_image_block(block) {
        return Ok(());
    }
    let raw_url = block
        .get("source")
        .and_then(|s| s.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let (media_type, data_b64) =
        fetch_image_as_base64_with_policy(&raw_url, allow_loopback, total_downloaded_bytes)
            .await
            .map_err(|msg| super::types::ErrorResponse::new("invalid_request_error", msg))?;
    block["source"] = json!({
        "type": "base64",
        "media_type": media_type,
        "data": data_b64,
    });
    Ok(())
}

async fn resolve_url_images_with_policy(
    payload: &mut super::types::MessagesRequest,
    allow_loopback: bool,
) -> Result<(), super::types::ErrorResponse> {
    let url_image_count: usize = payload
        .messages
        .iter()
        .filter_map(|msg| msg.content.as_array())
        .flat_map(|blocks| blocks.iter())
        .map(|b| match b.get("type").and_then(Value::as_str) {
            Some("image") => usize::from(is_url_image_block(b)),
            Some("tool_result") => b
                .get("content")
                .and_then(Value::as_array)
                .map_or(0, |inner| inner.iter().filter(|ib| is_url_image_block(ib)).count()),
            _ => 0,
        })
        .sum();
    if url_image_count == 0 {
        return Ok(());
    }
    if url_image_count > MAX_URL_IMAGES_PER_REQUEST {
        return Err(super::types::ErrorResponse::new(
            "invalid_request_error",
            format!(
                "Too many URL images in request: maximum allowed is {MAX_URL_IMAGES_PER_REQUEST}"
            ),
        ));
    }

    let mut total_downloaded_bytes = 0usize;
    for msg in &mut payload.messages {
        let Some(blocks) = msg.content.as_array_mut() else {
            continue;
        };
        for block in blocks {
            match block.get("type").and_then(Value::as_str) {
                Some("image") => {
                    resolve_url_image_block(block, allow_loopback, &mut total_downloaded_bytes)
                        .await?;
                }
                Some("tool_result") => {
                    if let Some(inner) = block.get_mut("content").and_then(Value::as_array_mut) {
                        for ib in inner {
                            resolve_url_image_block(
                                ib,
                                allow_loopback,
                                &mut total_downloaded_bytes,
                            )
                            .await?;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// 扫描请求消息（含 `tool_result` 内嵌图片）中的 `image.source.type == "url"`，
/// 通过带 SSRF 防护的 HTTP 客户端拉取并原地改写为 `base64` 数据源。
pub(crate) async fn resolve_url_images_in_request(
    payload: &mut super::types::MessagesRequest,
) -> Result<(), super::types::ErrorResponse> {
    resolve_url_images_with_policy(payload, false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(input: Value) -> CompletedToolUse {
        CompletedToolUse {
            id: "toolu_1".to_string(),
            name: "web_fetch".to_string(),
            input,
        }
    }

    fn typed(name: &str, tool_type: Option<&str>) -> super::super::types::Tool {
        super::super::types::Tool {
            tool_type: tool_type.map(str::to_string),
            name: name.to_string(),
            description: String::new(),
            input_schema: Default::default(),
            max_uses: None,
            cache_control: None,
            ..Default::default()
        }
    }

    #[test]
    fn detects_only_typed_web_fetch() {
        assert!(is_native_web_fetch_tool(&typed(
            "web_fetch",
            Some("web_fetch_20250910")
        )));
        // 普通同名工具由客户端执行，不算原生工具
        assert!(!is_native_web_fetch_tool(&typed("web_fetch", None)));
        // web_search 不走这里
        assert!(!is_native_web_fetch_tool(&typed(
            "web_search",
            Some("web_search_20250305")
        )));
    }

    #[test]
    fn private_and_metadata_addresses_are_blocked() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(is_blocked_ip(ip.parse().unwrap()), "{ip} 应被拒绝");
        }
        for ip in ["93.184.216.34", "1.1.1.1", "2606:4700::1111"] {
            assert!(!is_blocked_ip(ip.parse().unwrap()), "{ip} 应被放行");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_is_checked_as_ipv4() {
        // ::ffff:127.0.0.1 等价于 127.0.0.1
        assert!(is_blocked_ip("::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn url_without_scheme_defaults_to_https() {
        assert_eq!(
            normalize_url("example.com/a").unwrap(),
            "https://example.com/a"
        );
        assert!(normalize_url("ftp://example.com").is_err());
        assert!(normalize_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn internal_hosts_are_rejected_before_any_request() {
        assert!(parse_and_check("http://127.0.0.1:8080/").is_err());
        assert!(parse_and_check("http://localhost/").is_err());
        assert!(parse_and_check("http://169.254.169.254/latest/meta-data/").is_err());
    }

    #[test]
    fn html_strips_scripts_styles_and_keeps_text() {
        let html = r#"<html><head><style>.a{color:red}</style>
            <script>var x = "</p>";</script></head>
            <body><h1>Title</h1><p>Hello&nbsp;<b>world</b> &amp; friends</p>
            <ul><li>one</li><li>two</li></ul></body></html>"#;
        let text = html_to_text(html);
        assert!(text.contains("Title"), "{text}");
        assert!(text.contains("Hello world & friends"), "{text}");
        assert!(text.contains("one"), "{text}");
        assert!(!text.contains("var x"), "{text}");
        assert!(!text.contains("color:red"), "{text}");
        assert!(!text.contains('<'), "{text}");
    }

    #[test]
    fn html_handles_multibyte_text_without_panicking() {
        let html = "<p>中文标题</p><p>段落内容，包含标点。</p>";
        let text = html_to_text(html);
        assert!(text.contains("中文标题"), "{text}");
        assert!(text.contains("段落内容"), "{text}");
    }

    #[test]
    fn fetched_outcome_shape_matches_contract() {
        let outcome = FetchOutcome::Fetched {
            url: "https://example.com".to_string(),
            media_type: "text/html".to_string(),
            text: "hello".to_string(),
            truncated: false,
            citations_enabled: true,
        };
        let block = outcome.client_block();
        assert_eq!(block["type"], "web_fetch_result");
        assert_eq!(block["content"]["type"], "document");
        assert_eq!(block["content"]["source"]["media_type"], "text/plain");
        assert_eq!(block["content"]["source"]["data"], "hello");
        assert_eq!(block["content"]["citations"]["enabled"], true);
        assert!(outcome.model_content().contains("https://example.com"));
        assert!(!outcome.is_error());
    }

    #[test]
    fn failed_outcome_carries_error_code() {
        let outcome = FetchOutcome::Failed {
            url: "https://example.com".to_string(),
            error_code: "url_not_accessible",
        };
        assert_eq!(outcome.client_block()["type"], "web_fetch_tool_result_error");
        assert_eq!(outcome.client_block()["error_code"], "url_not_accessible");
        assert!(outcome.model_content().contains("url_not_accessible"));
        assert!(outcome.is_error());
    }

    #[test]
    fn missing_url_is_invalid_input() {
        let outcome = futures::executor::block_on(fetch(&tool(json!({"prompt": "x"}))));
        assert!(matches!(
            outcome,
            FetchOutcome::Failed {
                error_code: "invalid_tool_input",
                ..
            }
        ));
    }

    #[test]
    fn domain_policy_blocks_disallowed_urls_before_network_io() {
        let allow_policy = WebFetchPolicy {
            allowed_domains: Some(vec!["docs.rs".to_string()]),
            ..Default::default()
        };
        let blocked = futures::executor::block_on(fetch_with_policy(
            &tool(json!({"url": "https://example.com/page"})),
            &allow_policy,
        ));
        assert!(matches!(
            blocked,
            FetchOutcome::Failed {
                error_code: "url_not_allowed",
                ..
            }
        ));
        assert_eq!(blocked.client_block()["type"], "web_fetch_tool_result_error");
        assert_eq!(blocked.client_block()["error_code"], "url_not_allowed");

        let deny_policy = WebFetchPolicy {
            blocked_domains: Some(vec!["evil.example.com".to_string()]),
            ..Default::default()
        };
        let sub_blocked = futures::executor::block_on(fetch_with_policy(
            &tool(json!({"url": "https://api.evil.example.com/data"})),
            &deny_policy,
        ));
        assert!(matches!(
            sub_blocked,
            FetchOutcome::Failed {
                error_code: "url_not_allowed",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn url_image_resolver_downloads_valid_png_and_blocks_ssrf() {
        use axum::{Router, http::header, routing::get};
        use base64::{Engine, engine::general_purpose::STANDARD};

        // 最小合法 1x1 PNG 魔数头 + 载荷
        let png_bytes: Vec<u8> = vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
        ];
        let served = png_bytes.clone();
        let app = Router::new().route(
            "/dot.bin",
            get(move || {
                let body = served.clone();
                async move {
                    // 故意返回 application/octet-stream，验证魔数识别生效
                    ([(header::CONTENT_TYPE, "application/octet-stream")], body)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let img_url = format!("http://{addr}/dot.bin");

        // 1. 生产默认策略：127.0.0.1 必须被 SSRF 守卫拦截并返回 invalid_request_error
        let mut blocked_req: super::super::types::MessagesRequest = serde_json::from_value(json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 64,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "url", "url": img_url.clone()}},
                    {"type": "text", "text": "describe"}
                ]
            }]
        }))
        .unwrap();
        let err = resolve_url_images_in_request(&mut blocked_req)
            .await
            .expect_err("loopback URL must be blocked by SSRF guard");
        assert_eq!(err.error.error_type, "invalid_request_error");

        // 2. 允许测试回环时：成功拉取并原地转换为 base64 image/png（含 tool_result 内嵌图片）
        let mut ok_req: super::super::types::MessagesRequest = serde_json::from_value(json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 64,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "url", "url": img_url.clone()}},
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_01",
                        "content": [
                            {"type": "image", "source": {"type": "url", "url": img_url}}
                        ]
                    }
                ]
            }]
        }))
        .unwrap();
        resolve_url_images_with_policy(&mut ok_req, true)
            .await
            .expect("valid PNG download should succeed");

        let expected_b64 = STANDARD.encode(&png_bytes);
        let blocks = ok_req.messages[0].content.as_array().unwrap();
        assert_eq!(blocks[0]["source"]["type"], "base64");
        assert_eq!(blocks[0]["source"]["media_type"], "image/png");
        assert_eq!(blocks[0]["source"]["data"], expected_b64);
        assert_eq!(blocks[1]["content"][0]["source"]["type"], "base64");
        assert_eq!(blocks[1]["content"][0]["source"]["media_type"], "image/png");
        assert_eq!(blocks[1]["content"][0]["source"]["data"], expected_b64);

        server.abort();
    }

    #[tokio::test]
    async fn bracketed_ipv6_loopback_and_special_ranges_are_blocked() {
        assert!(parse_and_check("http://[::1]:8990/").is_err());
        assert!(parse_and_check("http://[64:ff9b::a9fe:a9fe]/").is_err());

        for ip in [
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "::7f00:1",
            "ff02::1",
            "224.0.0.1",
            "240.0.0.1",
        ] {
            assert!(is_blocked_ip(ip.parse().unwrap()), "{ip} must be blocked");
        }

        let outcome = fetch(&tool(json!({"url": "http://[::1]:8990/"}))).await;
        assert!(matches!(
            outcome,
            FetchOutcome::Failed {
                error_code: "url_not_accessible",
                ..
            }
        ));

        let nat64_outcome = fetch(&tool(json!({"url": "http://[64:ff9b::a9fe:a9fe]/"}))).await;
        assert!(matches!(
            nat64_outcome,
            FetchOutcome::Failed {
                error_code: "url_not_accessible",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn redirect_rejects_https_to_http_downgrade_and_rechecks_ssrf() {
        use axum::{Router, http::StatusCode, http::header, routing::get};

        let https_origin = reqwest::Url::parse("https://example.com/start").unwrap();
        assert_eq!(
            resolve_redirect_url(&https_origin, "http://example.com/downgrade").unwrap_err(),
            RedirectError::SchemeDowngrade
        );
        assert_eq!(
            resolve_redirect_url(&https_origin, "/still-https")
                .unwrap()
                .as_str(),
            "https://example.com/still-https"
        );

        let app = Router::new().route(
            "/hop",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://[64:ff9b::a9fe:a9fe]/meta")],
                    "",
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let res = fetch_text_with_options(
            &format!("http://{addr}/hop"),
            &WebFetchPolicy::default(),
            true,
        )
        .await;
        assert_eq!(res.unwrap_err(), "url_not_accessible");

        server.abort();
    }

    #[test]
    fn html_to_text_handles_cjk_with_script_and_style_tags_without_copy_storm() {
        // 构造 16 字节切分点恰好落在多字节中文字符内部，且含大小写混合 <SCRIPT>/<STYLE>/注释
        let cjk_body = "中文段落测试内容，验证多字节边界不会触发全串重分配。".repeat(200);
        let html = format!(
            "<html><head><STYLE type=\"text/css\">body{{font-family:'宋体'}}/*中文样式*/</STYLE>\
             <SCRIPT type=\"module\">const s = \"中文脚本 </p> <div>\";</SCRIPT></head>\
             <body><!-- 顶部中文注释 --><h1>中文主标题</h1><p>{cjk_body}&amp;尾注</p></body></html>"
        );
        let text = html_to_text(&html);
        assert!(text.contains("中文主标题"), "{text}");
        assert!(text.contains("中文段落测试内容"), "{text}");
        assert!(text.contains("&尾注"), "{text}");
        assert!(!text.contains("中文脚本"), "{text}");
        assert!(!text.contains("中文样式"), "{text}");
        assert!(!text.contains("顶部中文注释"), "{text}");
        assert!(!text.contains('<'), "{text}");
        assert!(!text.contains('>'), "{text}");
    }

    #[tokio::test]
    async fn url_image_resolver_enforces_per_request_image_count_cap() {
        let images: Vec<Value> = (0..=MAX_URL_IMAGES_PER_REQUEST)
            .map(|i| {
                json!({
                    "type": "image",
                    "source": {
                        "type": "url",
                        "url": format!("https://example.com/img_{i}.png")
                    }
                })
            })
            .collect();
        let mut req: super::super::types::MessagesRequest = serde_json::from_value(json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 64,
            "messages": [{"role": "user", "content": images}]
        }))
        .unwrap();
        let err = resolve_url_images_with_policy(&mut req, true)
            .await
            .expect_err("more than 32 URL images must be rejected");
        assert_eq!(err.error.error_type, "invalid_request_error");
        assert!(err.error.message.contains("32"), "{}", err.error.message);
    }

    #[test]
    fn is_blocked_ip_covers_teredo_site_local_v6_docs_v4_translated_discard_and_ietf_v4() {
        for blocked in [
            "2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo
            "2001:db8::1",                          // IPv6 documentation
            "fec0::1",                              // deprecated site-local
            "::ffff:0:127.0.0.1",                   // IPv4-translated
            "100::1",                               // RFC 6666 discard-only
            "192.0.0.1",                            // IETF protocol assignments
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected {blocked} to be blocked");
        }
        // Public addresses must remain allowed
        for allowed in ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected {allowed} to be allowed");
        }
    }

    #[test]
    fn normalize_url_rejects_non_http_schemes_and_keeps_host_ports() {
        for bad in [
            "",
            "   ",
            "javascript:alert(1)",
            "DATA:text/html,hi",
            "file:/etc/passwd",
            "about:blank",
            "ftp://example.com/a",
        ] {
            assert_eq!(
                normalize_url(bad),
                Err("url_not_accessible"),
                "expected {bad:?} to be rejected"
            );
        }
        assert_eq!(
            normalize_url("example.com:8080/a:b"),
            Ok("https://example.com:8080/a:b".to_string())
        );
        assert_eq!(
            normalize_url("localhost:8080/test"),
            Ok("https://localhost:8080/test".to_string())
        );
    }

    #[test]
    fn html_to_text_closes_whitespace_script_tags_and_respects_block_boundaries() {
        let html = "<script>const fake = '</scripting>';</script >\
                    <style>body{color:red}</style\n>\
                    <p>Alpha</p><picture>Beta</picture><link>Gamma</link><track>Delta</track>";
        let text = html_to_text(html);
        assert!(text.contains("Alpha"), "{text}");
        assert!(text.contains("Beta"), "{text}");
        assert!(text.contains("Gamma"), "{text}");
        assert!(text.contains("Delta"), "{text}");
        assert!(!text.contains("fake"), "{text}");
        assert!(!text.contains("color:red"), "{text}");
        // `<picture>` / `<link>` / `<track>` 不应触发 `<p`/`<li`/`<tr` 块级换行
        assert!(
            text.contains("Beta Gamma Delta"),
            "non-block tags must not inject newlines: {text:?}"
        );
    }

    #[tokio::test]
    async fn fetch_text_rejects_oversized_redirect_target_url() {
        use axum::{Router, http::StatusCode, response::IntoResponse, routing::get};

        let huge_target = format!("/{}", "a".repeat(MAX_URL_LEN + 64));
        let app = Router::new().route(
            "/hop",
            get(move || {
                let target = huge_target.clone();
                async move { (StatusCode::FOUND, [("location", target)]).into_response() }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let res = fetch_text_with_options(
            &format!("http://{addr}/hop"),
            &WebFetchPolicy::default(),
            true,
        )
        .await;
        assert_eq!(res.unwrap_err(), "url_too_long");
        server.abort();
    }

    #[test]
    fn blocked_ip_includes_rfc2544_benchmark_range() {
        assert!(is_blocked_ip("198.18.0.1".parse().unwrap()));
        assert!(is_blocked_ip("198.19.255.254".parse().unwrap()));
        assert!(!is_blocked_ip("198.20.0.1".parse().unwrap()));
    }
}
