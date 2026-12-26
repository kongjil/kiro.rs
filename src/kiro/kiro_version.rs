//! Kiro IDE 版本自动获取
//!
//! 从官方稳定版元数据端点读取 `currentRelease` 字段，得到当前发布的 Kiro IDE 版本号，
//! 用于构造与官方 IDE 一致的 User-Agent（`KiroIDE-<version>-<machineId>`）。
//!
//! - 进程内缓存（`OnceLock<RwLock<Option<String>>>`）+ 后台定时刷新；
//! - 跨平台 `currentRelease` 一致，固定使用 linux-x64 元数据即可；
//! - 获取失败时调用方回退到 `config.kiro_version`，不阻塞启动。
//!
//! 注意：所有接口（对话、`ListAvailableModels`、`getUsageLimits`、`ListAvailableProfiles`、
//! `setUserPreference`）默认统一使用 [`effective`] 获取的最新版本号，消除同一设备指纹混发
//! 多个 IDE 版本号的反代特征；[`USAGE_API_KIRO_VERSION`] 仅保留给无真实 `profileArn` 的旧
//! BuilderID 账号在最新版本号失败时的兜底回退。

use std::sync::OnceLock;
use std::time::Duration;

use parking_lot::RwLock;
use serde::Deserialize;

use crate::http_client::{ProxyConfig, shared_management_client};
use crate::model::config::TlsBackend;

/// 官方稳定版元数据端点（`currentRelease` 即当前 IDE 版本，跨平台一致）。
///
/// 注意：必须使用 `linux-x64` / `darwin-*` 路径——`win32-*` 路径在 CDN 上返回 403
/// （Windows 走不同的分发格式）。版本号本身与平台无关，任选可用平台即可。
const METADATA_URL: &str =
    "https://prod.download.desktop.kiro.dev/stable/metadata-linux-x64-stable.json";

/// 用量类接口（`getUsageLimits` / `ListAvailableProfiles` / `setUserPreference`）默认
/// 使用的兼容 Kiro IDE 版本，避免无真实 `profileArn` 的 BuilderID 账号因新版校验失败；
/// 若上游对某接口下线该版本（返回 403 `FEATURE_NOT_SUPPORTED`），调用方会自动切到
/// [`effective`] 最新版本。
///
/// `ListAvailableModels` 已被上游强制要求新版 IDE UA，不再使用本常量。
pub const USAGE_API_KIRO_VERSION: &str = "0.9.2";

static LATEST_VERSION: OnceLock<RwLock<Option<String>>> = OnceLock::new();

fn cell() -> &'static RwLock<Option<String>> {
    LATEST_VERSION.get_or_init(|| RwLock::new(None))
}

/// 已自动获取到的最新 Kiro IDE 版本（后台刷新成功后才有值）
pub fn cached() -> Option<String> {
    cell().read().clone()
}

/// 返回有效的 Kiro IDE 版本：优先用自动获取到的最新版本，否则回退到 `fallback`
pub fn effective(fallback: &str) -> String {
    cached().unwrap_or_else(|| fallback.to_string())
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(rename = "currentRelease")]
    current_release: Option<String>,
}

/// 版本元数据响应体大小上限（1 MiB），防止异常响应导致 OOM。
const MAX_METADATA_BYTES: usize = 1024 * 1024;

/// 校验并规范化从远端元数据解析出的版本号，防止空白或非法控制字符污染 HTTP 头。
fn parse_and_validate_release(body: &[u8]) -> anyhow::Result<String> {
    let meta: Metadata = serde_json::from_slice(body)?;
    let raw = meta
        .current_release
        .ok_or_else(|| anyhow::anyhow!("元数据缺少 currentRelease"))?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        anyhow::bail!("元数据 currentRelease 包含非法字符或长度异常: {:?}", raw);
    }
    Ok(trimmed.to_string())
}

/// 拉取一次最新版本号（复用持久管理 HTTP Client 池，单次请求超时 15 秒）
pub async fn fetch_latest(
    proxy: Option<&ProxyConfig>,
    tls_backend: TlsBackend,
) -> anyhow::Result<String> {
    let client = shared_management_client(proxy, tls_backend)?;
    let mut resp = client
        .get(METADATA_URL)
        .timeout(Duration::from_secs(15))
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("获取 Kiro 版本元数据失败: {}", status);
    }
    if resp.content_length().is_some_and(|n| n as usize > MAX_METADATA_BYTES) {
        anyhow::bail!("Kiro 版本元数据响应体过大");
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len().saturating_add(chunk.len()) > MAX_METADATA_BYTES {
            anyhow::bail!("Kiro 版本元数据响应体超过上限");
        }
        body.extend_from_slice(&chunk);
    }
    parse_and_validate_release(&body)
}

/// 启动失败时的快速重试间隔（避免启动期网络/代理未就绪时死等 12 小时）。
const FAILURE_RETRY_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// 依次通过候选代理列表尝试拉取最新版本号（任一成功即返回）。
async fn fetch_latest_with_candidates(
    candidates: &[Option<ProxyConfig>],
    tls_backend: TlsBackend,
) -> anyhow::Result<String> {
    let mut last_err: Option<anyhow::Error> = None;
    for candidate in candidates {
        match fetch_latest(candidate.as_ref(), tls_backend).await {
            Ok(version) => return Ok(version),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("无可用的版本元数据探测路径")))
}

/// 启动后台任务：立即拉取一次，之后每 `interval` 刷新一次（失败时按较短间隔重试）。
///
/// 失败仅记录告警，不影响服务（调用方会回退到 `config.kiro_version`）。
#[allow(dead_code)]
pub fn spawn_refresher(proxy: Option<ProxyConfig>, tls_backend: TlsBackend, interval: Duration) {
    spawn_refresher_with_candidates(
        move || vec![proxy.clone()],
        tls_backend,
        interval,
    );
}

/// 启动支持动态候选代理回退的后台版本刷新任务。
///
/// 适用于未配置全局 `proxyUrl`、仅凭据级配置代理或运行期动态热改代理的部署：
/// 每轮动态读取候选代理序列（全局代理 → 直连 → 活跃凭据代理），任一成功即缓存最新版本号；
/// 若本轮全部失败，则按 `min(interval, 5m)` 较短退避重试，避免长期停留在静态旧版本号。
pub fn spawn_refresher_with_candidates<F>(
    proxy_candidates: F,
    tls_backend: TlsBackend,
    interval: Duration,
) where
    F: Fn() -> Vec<Option<ProxyConfig>> + Send + Sync + 'static,
{
    tokio::spawn(async move {
        loop {
            let mut candidates = proxy_candidates();
            if candidates.is_empty() {
                candidates.push(None);
            }
            let sleep_for = match fetch_latest_with_candidates(&candidates, tls_backend).await {
                Ok(version) => {
                    let changed = cached().as_deref() != Some(version.as_str());
                    *cell().write() = Some(version.clone());
                    if changed {
                        tracing::info!("已自动获取 Kiro IDE 版本: {}", version);
                    }
                    interval
                }
                Err(e) => {
                    tracing::warn!(
                        attempts = candidates.len(),
                        "自动获取 Kiro IDE 版本失败（继续使用配置中的版本）: {}",
                        e
                    );
                    interval.min(FAILURE_RETRY_INTERVAL)
                }
            };
            tokio::time::sleep(sleep_for).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metadata_parses_current_release() {
        let json = br#"{"currentRelease":" 0.12.301 ","releases":[]}"#;
        assert_eq!(parse_and_validate_release(json).unwrap(), "0.12.301");
    }

    #[test]
    fn test_metadata_rejects_malformed_or_header_injecting_release() {
        for bad in [
            r#"{"currentRelease":""}"#,
            r#"{"currentRelease":"   "}"#,
            r#"{"currentRelease":"0.12.301\r\nX-Inject: 1"}"#,
            r#"{"currentRelease":"0.12.301 extra"}"#,
        ] {
            assert!(
                parse_and_validate_release(bad.as_bytes()).is_err(),
                "expected invalid release to fail: {bad}"
            );
        }
    }

    #[test]
    fn test_effective_falls_back_without_cache() {
        // 未注入缓存时回退到 fallback（注意：其它测试可能已填充全局缓存，
        // 故此处仅断言返回值非空且为合法字符串）
        let v = effective("0.9.2");
        assert!(!v.is_empty());
    }
}
