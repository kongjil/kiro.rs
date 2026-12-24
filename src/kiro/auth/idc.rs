//! AWS SSO OIDC 设备授权登录流程
//!
//! 实现三步流程：
//! 1. 注册 OIDC 客户端（register_client）
//! 2. 发起设备授权，获取用户验证码（start_device_authorization）
//! 3. 轮询令牌端点，等待用户完成授权（poll_token）

use std::time::Duration;

use anyhow::Context;

use crate::http_client::{ProxyConfig, shared_management_client_no_redirect};
use crate::kiro::model::token_refresh::{
    AuthCodeTokenRequest, CreateTokenRequest, CreateTokenResponse, OidcErrorResponse,
    RegisterClientRequest, RegisterClientResponse, StartDeviceAuthorizationRequest,
    StartDeviceAuthorizationResponse,
};
use crate::model::config::Config;

/// 设备授权轮询结果
#[derive(Debug)]
pub enum PollResult {
    /// 用户尚未完成授权，继续等待
    Pending,
    /// 授权成功，返回 token
    Success(CreateTokenResponse),
    /// 设备码已过期，需重新发起
    Expired,
    /// 其他错误
    Error(anyhow::Error),
}

/// AWS Builder ID / IAM Identity Center 的默认 Start URL
pub const BUILDER_ID_START_URL: &str = "https://view.awsapps.com/start";

/// Kiro IDE 使用的 OIDC 作用域
const KIRO_SCOPES: &[&str] = &[
    "codewhisperer:completions",
    "codewhisperer:analysis",
    "codewhisperer:conversations",
    "codewhisperer:transformations",
    "codewhisperer:taskassist",
];

/// 校验 AWS Region 合法性，防止由不可信回调参数注入自定义域名（SSRF）或 CRLF 响应头。
pub fn validate_aws_region(region: &str) -> anyhow::Result<&str> {
    let region = region.trim();
    if region.is_empty()
        || region.len() > 64
        || !region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || !region.as_bytes()[0].is_ascii_lowercase()
        || !region.as_bytes()[region.len() - 1].is_ascii_alphanumeric()
        || region.contains("--")
    {
        anyhow::bail!("非法的 AWS region: {:?}", region);
    }
    Ok(region)
}

/// 校验 AWS SSO OIDC 端点 URL（必须为 https、非 IP 字面量、不含控制字符，且主机落于 AWS 官方域名）。
pub fn validate_aws_oidc_endpoint(
    raw_url: &str,
    allow_awsapps: bool,
) -> anyhow::Result<reqwest::Url> {
    if raw_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        anyhow::bail!("AWS OIDC 端点 URL 包含非法控制字符");
    }
    let url = reqwest::Url::parse(raw_url.trim())
        .map_err(|e| anyhow::anyhow!("AWS OIDC 端点 URL 无法解析: {}", e))?;
    if !url.scheme().eq_ignore_ascii_case("https") {
        anyhow::bail!("AWS OIDC 端点 URL 必须为 https");
    }
    let host = match url.host_str() {
        Some(h) if !h.is_empty() => h.to_ascii_lowercase(),
        _ => anyhow::bail!("AWS OIDC 端点 URL 缺少 host"),
    };
    if host.parse::<std::net::IpAddr>().is_ok() {
        anyhow::bail!("AWS OIDC 端点 host 不能是 IP 字面量");
    }
    let allowed = host.ends_with(".amazonaws.com")
        || host.ends_with(".amazonaws.com.cn")
        || (allow_awsapps && host.ends_with(".awsapps.com"));
    if !allowed {
        anyhow::bail!("AWS OIDC 端点 host '{}' 不在允许的 AWS 域名列表中", host);
    }
    Ok(url)
}

fn oidc_endpoint(region: &str) -> anyhow::Result<String> {
    let region = validate_aws_region(region)?;
    Ok(format!("https://oidc.{}.amazonaws.com", region))
}

/// 与 `refresh_idc_token` 对齐的 AWS SDK JS User-Agent（避免 OIDC 登录请求暴露非官方指纹）。
fn oidc_user_agent(config: &Config) -> String {
    format!(
        "aws-sdk-js/3.980.0 ua/2.1 os/{} lang/js md/nodejs#{} api/sso-oidc#3.980.0 m/E KiroIDE",
        config.system_version, config.node_version
    )
}

fn apply_oidc_headers(
    req: reqwest::RequestBuilder,
    host: &str,
    config: &Config,
) -> reqwest::RequestBuilder {
    req.header("content-type", "application/json")
        .header("x-amz-user-agent", "aws-sdk-js/3.980.0 KiroIDE")
        .header("user-agent", oidc_user_agent(config))
        .header("host", host)
        .header("amz-sdk-invocation-id", uuid::Uuid::new_v4().to_string())
        .header("amz-sdk-request", "attempt=1; max=4")
        .timeout(Duration::from_secs(30))
}

fn build_device_register_request(start_url: &str) -> RegisterClientRequest {
    RegisterClientRequest {
        client_name: "Kiro IDE".to_string(),
        client_type: "public".to_string(),
        scopes: KIRO_SCOPES.iter().map(|s| s.to_string()).collect(),
        grant_types: vec![
            "urn:ietf:params:oauth:grant-type:device_code".to_string(),
            "refresh_token".to_string(),
        ],
        issuer_url: start_url.to_string(),
        redirect_uris: None,
    }
}

/// 注册 OIDC 客户端
///
/// 每次发起设备授权前调用，获得 clientId 和 clientSecret。
/// 注册结果有过期时间（通常数天），但此处每次重新注册以保持简单。
/// `start_url` 作为 issuerUrl 一并提交：Builder ID 为默认 Start URL，
/// 企业 IAM Identity Center 为组织自己的 Start URL。
pub async fn register_client(
    region: &str,
    start_url: &str,
    config: &Config,
    proxy: Option<&ProxyConfig>,
) -> anyhow::Result<RegisterClientResponse> {
    let region = validate_aws_region(region)?;
    let url = format!("{}/client/register", oidc_endpoint(region)?);
    let host = format!("oidc.{}.amazonaws.com", region);
    let client = shared_management_client_no_redirect(proxy, config.tls_backend)?;
    let body = build_device_register_request(start_url);

    let resp = apply_oidc_headers(client.post(&url), &host, config)
        .json(&body)
        .send()
        .await
        .context("注册 OIDC 客户端请求失败")?;

    let status = resp.status();
    if !status.is_success() {
        let body_text = resp.text().await.unwrap_or_default();
        anyhow::bail!("注册 OIDC 客户端失败 {}: {}", status, body_text);
    }

    resp.json::<RegisterClientResponse>()
        .await
        .context("解析注册响应失败")
}

/// 发起设备授权，返回供用户访问的验证码和 URL
pub async fn start_device_authorization(
    region: &str,
    start_url: &str,
    client_id: &str,
    client_secret: &str,
    config: &Config,
    proxy: Option<&ProxyConfig>,
) -> anyhow::Result<StartDeviceAuthorizationResponse> {
    let region = validate_aws_region(region)?;
    let url = format!("{}/device_authorization", oidc_endpoint(region)?);
    let host = format!("oidc.{}.amazonaws.com", region);
    let client = shared_management_client_no_redirect(proxy, config.tls_backend)?;

    let body = StartDeviceAuthorizationRequest {
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
        start_url: start_url.to_string(),
    };

    let resp = apply_oidc_headers(client.post(&url), &host, config)
        .json(&body)
        .send()
        .await
        .context("发起设备授权请求失败")?;

    let status = resp.status();
    if !status.is_success() {
        let body_text = resp.text().await.unwrap_or_default();
        anyhow::bail!("发起设备授权失败 {}: {}", status, body_text);
    }

    resp.json::<StartDeviceAuthorizationResponse>()
        .await
        .context("解析设备授权响应失败")
}

/// 轮询一次令牌端点
///
/// 返回 `PollResult`，由调用方决定是否继续轮询。
pub async fn poll_token(
    region: &str,
    client_id: &str,
    client_secret: &str,
    device_code: &str,
    config: &Config,
    proxy: Option<&ProxyConfig>,
) -> PollResult {
    let region = match validate_aws_region(region) {
        Ok(r) => r,
        Err(e) => return PollResult::Error(e),
    };
    let endpoint = match oidc_endpoint(region) {
        Ok(e) => e,
        Err(e) => return PollResult::Error(e),
    };
    let url = format!("{}/token", endpoint);
    let host = format!("oidc.{}.amazonaws.com", region);
    let client = match shared_management_client_no_redirect(proxy, config.tls_backend) {
        Ok(c) => c,
        Err(e) => return PollResult::Error(e),
    };

    let body = CreateTokenRequest {
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
        grant_type: "urn:ietf:params:oauth:grant-type:device_code".to_string(),
        device_code: device_code.to_string(),
    };

    let resp = match apply_oidc_headers(client.post(&url), &host, config)
        .json(&body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return PollResult::Error(e.into()),
    };

    let status = resp.status();

    if status.is_success() {
        return match resp.json::<CreateTokenResponse>().await {
            Ok(token) => PollResult::Success(token),
            Err(e) => PollResult::Error(e.into()),
        };
    }

    let body_text = match resp.text().await {
        Ok(t) => t,
        Err(e) => return PollResult::Error(e.into()),
    };

    // 解析标准 OIDC 错误码
    if let Ok(err_resp) = serde_json::from_str::<OidcErrorResponse>(&body_text) {
        match err_resp.error.as_str() {
            "authorization_pending" => return PollResult::Pending,
            "slow_down" => return PollResult::Pending,
            "expired_token" => return PollResult::Expired,
            "access_denied" => return PollResult::Error(anyhow::anyhow!("用户拒绝了授权请求")),
            _ => {}
        }
    }

    PollResult::Error(anyhow::anyhow!("轮询令牌失败 {}: {}", status, body_text))
}

/// 注册用于 Authorization Code + PKCE 流程的 AWS SSO OIDC 客户端（供 Portal `login_option=awsidc` 跳转使用）
pub async fn register_auth_code_client(
    region: &str,
    start_url: &str,
    redirect_uri: &str,
    config: &Config,
    proxy: Option<&ProxyConfig>,
) -> anyhow::Result<RegisterClientResponse> {
    let region = validate_aws_region(region)?;
    let url = format!("{}/client/register", oidc_endpoint(region)?);
    let host = format!("oidc.{}.amazonaws.com", region);
    let client = shared_management_client_no_redirect(proxy, config.tls_backend)?;

    let body = RegisterClientRequest {
        client_name: "Kiro IDE".to_string(),
        client_type: "public".to_string(),
        scopes: KIRO_SCOPES.iter().map(|s| s.to_string()).collect(),
        grant_types: vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ],
        issuer_url: start_url.to_string(),
        redirect_uris: Some(vec![redirect_uri.to_string()]),
    };

    let resp = apply_oidc_headers(client.post(&url), &host, config)
        .json(&body)
        .send()
        .await
        .context("注册 AWS SSO OIDC (auth_code) 客户端请求失败")?;

    let status = resp.status();
    if !status.is_success() {
        let body_text = resp.text().await.unwrap_or_default();
        anyhow::bail!("注册 AWS SSO OIDC 客户端失败 {}: {}", status, body_text);
    }

    let reg = resp
        .json::<RegisterClientResponse>()
        .await
        .context("解析 AWS SSO OIDC 注册响应失败")?;
    if let Some(ep) = reg.authorization_endpoint.as_deref().filter(|s| !s.is_empty()) {
        validate_aws_oidc_endpoint(ep, true)
            .context("AWS SSO OIDC authorizationEndpoint 被拒绝")?;
    }
    if let Some(ep) = reg.token_endpoint.as_deref().filter(|s| !s.is_empty()) {
        validate_aws_oidc_endpoint(ep, false).context("AWS SSO OIDC tokenEndpoint 被拒绝")?;
    }
    Ok(reg)
}

/// 构建 AWS SSO OIDC Authorization Code + PKCE 授权跳转 URL
pub fn build_auth_code_authorize_url(
    region: &str,
    authorization_endpoint: Option<&str>,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
) -> String {
    let base = authorization_endpoint
        .filter(|s| !s.is_empty())
        .map(|s| s.trim().replace(['\r', '\n'], ""))
        .unwrap_or_else(|| {
            let safe_region = validate_aws_region(region).unwrap_or("us-east-1");
            format!("https://oidc.{}.amazonaws.com/authorize", safe_region)
        });
    let scopes = KIRO_SCOPES.join(",");
    let sep = if base.contains('?') { '&' } else { '?' };
    format!(
        "{}{}response_type=code&client_id={}&redirect_uri={}&scopes={}&state={}&code_challenge={}&code_challenge_method=S256",
        base,
        sep,
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&scopes),
        urlencoding::encode(state),
        urlencoding::encode(code_challenge),
    )
}

/// 使用 Authorization Code + PKCE 换取 AWS SSO OIDC Token
pub async fn exchange_auth_code_for_token(
    region: &str,
    token_endpoint: Option<&str>,
    client_id: &str,
    client_secret: &str,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    config: &Config,
    proxy: Option<&ProxyConfig>,
) -> anyhow::Result<CreateTokenResponse> {
    let parsed_url = match token_endpoint.filter(|s| !s.is_empty()) {
        Some(ep) => validate_aws_oidc_endpoint(ep, false)
            .context("AWS SSO OIDC token_endpoint 被拒绝")?,
        None => {
            let region = validate_aws_region(region)?;
            reqwest::Url::parse(&format!("https://oidc.{}.amazonaws.com/token", region))
                .context("构造 AWS SSO OIDC token URL 失败")?
        }
    };
    let host = parsed_url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("AWS SSO OIDC token URL 缺少 host"))?
        .to_string();
    let url = parsed_url.to_string();
    let client = shared_management_client_no_redirect(proxy, config.tls_backend)?;

    let body = AuthCodeTokenRequest {
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
        grant_type: "authorization_code".to_string(),
        code: code.to_string(),
        redirect_uri: redirect_uri.to_string(),
        code_verifier: code_verifier.to_string(),
    };

    let resp = apply_oidc_headers(client.post(&url), &host, config)
        .json(&body)
        .send()
        .await
        .context("AWS SSO OIDC 授权码换取 Token 请求失败")?;

    let status = resp.status();
    if !status.is_success() {
        let body_text = resp.text().await.unwrap_or_default();
        anyhow::bail!(
            "AWS SSO OIDC 授权码换取 Token 失败 {}: {}",
            status,
            body_text
        );
    }

    resp.json::<CreateTokenResponse>()
        .await
        .context("解析 AWS SSO OIDC Token 响应失败")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_aws_region_accepts_valid_and_rejects_ssrf_or_crlf() {
        assert_eq!(validate_aws_region("us-east-1").unwrap(), "us-east-1");
        assert_eq!(
            validate_aws_region(" eu-central-1 ").unwrap(),
            "eu-central-1"
        );
        assert_eq!(
            validate_aws_region("us-gov-west-1").unwrap(),
            "us-gov-west-1"
        );

        for bad in [
            "",
            "evil.com#",
            "us-east-1.evil.com",
            "us-east-1/foo",
            "us-east-1\r\nX-Inject: 1",
            "US-EAST-1",
            "-us-east-1",
            "us-east-1-",
            "us--east-1",
        ] {
            assert!(
                validate_aws_region(bad).is_err(),
                "expected invalid region to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn validate_aws_oidc_endpoint_blocks_non_aws_hosts_and_crlf() {
        assert!(
            validate_aws_oidc_endpoint("https://oidc.us-east-1.amazonaws.com/token", false).is_ok()
        );
        assert!(
            validate_aws_oidc_endpoint("https://d-12345.awsapps.com/start", true).is_ok()
        );
        assert!(
            validate_aws_oidc_endpoint("https://d-12345.awsapps.com/token", false).is_err()
        );
        assert!(
            validate_aws_oidc_endpoint("http://oidc.us-east-1.amazonaws.com/token", false).is_err()
        );
        assert!(
            validate_aws_oidc_endpoint("https://evil-amazonaws.com/token", false).is_err()
        );
        assert!(
            validate_aws_oidc_endpoint("https://169.254.169.254/latest", true).is_err()
        );
        assert!(
            validate_aws_oidc_endpoint(
                "https://oidc.us-east-1.amazonaws.com/a\r\nSet-Cookie: x=1",
                true
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn exchange_auth_code_rejects_non_aws_token_endpoint() {
        let res = exchange_auth_code_for_token(
            "us-east-1",
            Some("https://attacker.example/token"),
            "cid",
            "csec",
            "code",
            "verifier",
            "http://127.0.0.1:3128/oauth/callback",
            &Config::default(),
            None,
        )
        .await;
        assert!(res.is_err());
    }

    #[test]
    fn device_register_client_name_matches_kiro_ide_and_headers_match_sdk() {
        let req = build_device_register_request(BUILDER_ID_START_URL);
        assert_eq!(req.client_name, "Kiro IDE");

        let cfg = Config::default();
        let ua = oidc_user_agent(&cfg);
        assert!(ua.contains("aws-sdk-js/3.980.0"));
        assert!(ua.contains("api/sso-oidc#3.980.0"));
        assert!(ua.ends_with("KiroIDE"));
    }

    #[test]
    fn build_auth_code_authorize_url_appends_ampersand_when_query_exists() {
        let url = build_auth_code_authorize_url(
            "us-east-1",
            Some("https://oidc.us-east-1.amazonaws.com/authorize?foo=bar"),
            "cid",
            "http://127.0.0.1:3128/oauth/callback",
            "st",
            "chal",
        );
        assert!(url.starts_with(
            "https://oidc.us-east-1.amazonaws.com/authorize?foo=bar&response_type=code"
        ));
    }
}
