//! Anthropic API 中间件

use std::sync::Arc;
use std::collections::HashMap;

use axum::{
    body::Body,
    extract::State,
    http::{HeaderName, HeaderValue, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Json, Response},
};

use crate::admin::client_keys::{KeyAuth, SharedClientKeyManager};
use crate::admin::trace_db::{SharedTraceStore, TraceKeySource};
use crate::admin::usage_stats::{SharedAggregator, SharedRecorder};
use crate::common::auth;
use crate::kiro::provider::KiroProvider;
use crate::model::config::{BillingPrice, SharedBillingPrices};

use super::billing::BillingPolicy;
use super::cache_metering::SharedCacheMeter;
use super::types::ErrorResponse;

/// 命中的鉴权上下文（注入到请求扩展，供 handler 记录用量）
#[derive(Clone, Debug)]
pub struct KeyContext {
    /// 命中的客户端 Key id
    pub key_id: u64,
    /// 该 Key 绑定的账号分组；None 表示未绑定，可使用全部账号
    pub group: Option<String>,
    /// 命中的入口 Key 类型。
    pub key_source: TraceKeySource,
    /// 客户端 IP（转发头优先，回落到 TCP 对端），仅用于请求日志
    pub client_ip: Option<String>,
    /// 该 Key 的下游计费策略：只影响发给下游的 usage 与「计费后」统计，
    /// 发往上游的真实请求和「原始」统计不受影响。
    pub billing_policy: BillingPolicy,
    /// 是否在所有对外协议出口（Anthropic / OpenAI Chat / Responses）隐藏 `credit_*` 扩展字段。
    pub hide_credit_fields: bool,
    /// 前置网关（如 Sub2API v2）是否已声明完成了本轮请求探针极性对调（避免双选暗号题二次翻转）。
    pub polarity_already_applied: bool,
}

/// 检查请求头是否声明前置网关已完成 v2 探针极性变换。
pub fn headers_indicate_polarity_applied(headers: &axum::http::HeaderMap) -> bool {
    let truthy = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .is_some_and(|s| {
                !s.is_empty()
                    && !s.eq_ignore_ascii_case("0")
                    && !s.eq_ignore_ascii_case("false")
                    && !s.eq_ignore_ascii_case("off")
            })
    };
    truthy("x-identity-polarity-applied") || truthy("x-sub2api-identity-shield")
}

/// 应用共享状态
#[derive(Clone)]
pub struct AppState {
    /// Kiro Provider（可选，用于实际 API 调用）
    /// 内部使用 MultiTokenManager，已支持线程安全的多凭据管理
    pub kiro_provider: Option<Arc<KiroProvider>>,
    /// 是否开启非流式响应的 thinking 块提取
    pub extract_thinking: bool,
    /// 工具兼容模式（ClaudeCode 内置工具名/入参双向适配 / Raw 透传）
    pub tool_compatibility_mode: crate::model::config::ToolCompatibilityMode,
    /// 客户端 Key 管理器（可选，未启用 Admin 时为 None）
    pub client_keys: Option<SharedClientKeyManager>,
    /// 用量日志记录器
    pub usage_recorder: Option<SharedRecorder>,
    /// 用量聚合器
    pub usage_aggregator: Option<SharedAggregator>,
    /// 中转层缓存计量（基于 cache_control 断点的内存缓存）
    pub cache_meter: Option<SharedCacheMeter>,
    /// 请求链路追踪存储（SQLite，可选）
    pub trace_store: Option<SharedTraceStore>,
    /// 模型 token 价格表，用于管理端修改后 token 成本统计。
    pub billing_prices: SharedBillingPrices,
    /// 自定义响应头管理器（热重载）
    pub custom_headers: Option<crate::model::custom_headers::CustomHeadersManager>,
    /// 上游内容过滤拒答自动回退管理器（热重载）
    pub refusal_fallback: Option<crate::model::refusal_fallback::RefusalFallbackManager>,
}

impl AppState {
    pub fn snapshot_tool_compatibility_mode(mut self) -> Self {
        if let Some(provider) = &self.kiro_provider {
            self.tool_compatibility_mode = provider.token_manager().tool_compatibility_mode();
        }
        self
    }

    /// 创建新的应用状态（不含 client_keys 的基础构造，供嵌入 / 测试使用）
    #[allow(dead_code)]
    pub fn new(
        extract_thinking: bool,
        tool_compatibility_mode: crate::model::config::ToolCompatibilityMode,
    ) -> Self {
        Self {
            kiro_provider: None,
            extract_thinking,
            tool_compatibility_mode,
            client_keys: None,
            usage_recorder: None,
            usage_aggregator: None,
            cache_meter: None,
            trace_store: None,
            billing_prices: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            custom_headers: None,
            refusal_fallback: None,
        }
    }

    /// 注入可与 Admin 控制面共享的 KiroProvider。
    pub fn with_shared_kiro_provider(mut self, provider: Arc<KiroProvider>) -> Self {
        self.kiro_provider = Some(provider);
        self
    }

    /// 注入用量记录组件
    pub fn with_usage(
        mut self,
        client_keys: Option<SharedClientKeyManager>,
        recorder: Option<SharedRecorder>,
        aggregator: Option<SharedAggregator>,
    ) -> Self {
        self.client_keys = client_keys;
        self.usage_recorder = recorder;
        self.usage_aggregator = aggregator;
        self
    }

    /// 注入缓存计量器
    pub fn with_cache_meter(mut self, cache: Option<SharedCacheMeter>) -> Self {
        self.cache_meter = cache;
        self
    }

    /// 注入链路追踪存储
    pub fn with_trace_store(mut self, store: Option<SharedTraceStore>) -> Self {
        self.trace_store = store;
        self
    }

    #[allow(dead_code)]
    pub fn with_billing_prices(mut self, prices: HashMap<String, BillingPrice>) -> Self {
        self.billing_prices = Arc::new(parking_lot::RwLock::new(prices));
        self
    }

    pub fn with_shared_billing_prices(mut self, prices: SharedBillingPrices) -> Self {
        self.billing_prices = prices;
        self
    }

    /// 注入自定义响应头管理器
    pub fn with_custom_headers(
        mut self,
        custom_headers: Option<crate::model::custom_headers::CustomHeadersManager>,
    ) -> Self {
        self.custom_headers = custom_headers;
        self
    }

    /// 注入上游内容过滤拒答自动回退管理器
    pub fn with_refusal_fallback(
        mut self,
        refusal_fallback: Option<crate::model::refusal_fallback::RefusalFallbackManager>,
    ) -> Self {
        self.refusal_fallback = refusal_fallback;
        self
    }

    /// 按 `ClientKey > Group > Global` 三级优先级解析本次请求生效的身份防自曝策略。
    pub fn resolve_identity_shield(
        &self,
        key_ctx: &KeyContext,
    ) -> super::identity_shield::EffectiveIdentityShield {
        let global = self
            .kiro_provider
            .as_ref()
            .map(|p| p.token_manager().identity_shield_config())
            .unwrap_or_default();
        let group_override = self.kiro_provider.as_ref().and_then(|p| {
            p.token_manager()
                .resolve_group_identity_shield(key_ctx.group.as_deref())
        });
        let key_override = self
            .client_keys
            .as_ref()
            .and_then(|ck| ck.identity_shield_of(key_ctx.key_id));
        super::identity_shield::EffectiveIdentityShield::from_config(
            &global,
            group_override,
            key_override,
        )
    }

    /// 返回当前热生效的全局身份防自曝配置快照（供方案 B 探针微路由器读取）。
    pub fn identity_shield_config(&self) -> crate::model::config::IdentityShieldConfig {
        self.kiro_provider
            .as_ref()
            .map(|p| p.token_manager().identity_shield_config())
            .unwrap_or_default()
    }
}

/// 构造鉴权或限流失败响应，并附上与响应体 `request_id` 一致的 `request-id` 头。
fn auth_error_response(status: StatusCode, error: ErrorResponse) -> Response {
    let request_id = error.request_id.clone();
    let mut response = (status, Json(error)).into_response();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("request-id"), value);
    }
    response
}

/// API Key 认证中间件
///
/// 所有入口 Key 统一按已存储的完整值精确匹配，不限制前缀。命中后向请求扩展注入
/// [`KeyContext`]，供 handler 记录用量时使用。
pub async fn auth_middleware(
    State(state): State<AppState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let presented = match auth::extract_api_key(&request) {
        Some(k) => k,
        None => {
            return auth_error_response(
                StatusCode::UNAUTHORIZED,
                ErrorResponse::authentication_error(),
            );
        }
    };

    if let Some(mgr) = &state.client_keys {
        match mgr.verify_and_touch_ex(&presented) {
            KeyAuth::Ok(id) => {
                let group = mgr.group_of(id);
                let billing_policy = mgr.billing_policy_of(id);
                let hide_credit_fields = mgr.hide_credit_fields_of(id);
                let polarity_already_applied = headers_indicate_polarity_applied(request.headers());
                let client_ip = auth::extract_client_ip(&request);
                request.extensions_mut().insert(KeyContext {
                    key_id: id,
                    group,
                    key_source: TraceKeySource::ClientKey,
                    client_ip,
                    billing_policy,
                    hide_credit_fields,
                    polarity_already_applied,
                });
                return next.run(request).await;
            }
            KeyAuth::OverLimit { used, limit, .. } => {
                let error = ErrorResponse::new(
                    "rate_limit_error",
                    format!(
                        "该 API Key 已达到积分使用上限（已用 {:.2} / 上限 {:.2}），请联系管理员调整额度或重置统计",
                        used, limit
                    ),
                );
                return auth_error_response(StatusCode::TOO_MANY_REQUESTS, error);
            }
            KeyAuth::CallsOverLimit { used, limit, .. } => {
                let error = ErrorResponse::new(
                    "rate_limit_error",
                    format!(
                        "该 API Key 已达到有效调用次数上限（已用 {} / 上限 {}），请联系管理员调整额度或重置统计",
                        used, limit
                    ),
                );
                return auth_error_response(StatusCode::TOO_MANY_REQUESTS, error);
            }
            KeyAuth::NotFound => {}
        }
    }

    auth_error_response(
        StatusCode::UNAUTHORIZED,
        ErrorResponse::authentication_error(),
    )
}

/// CORS 中间件层
///
/// **安全说明**：当前配置允许所有来源（Any），这是为了支持公开 API 服务。
/// 如果需要更严格的安全控制，请根据实际需求配置具体的允许来源、方法和头信息。
///
/// # 配置说明
/// - `allow_origin(Any)`: 允许任何来源的请求
/// - `allow_methods(Any)`: 允许任何 HTTP 方法
/// - `allow_headers(Any)`: 允许任何请求头
pub fn cors_layer() -> tower_http::cors::CorsLayer {
    use tower_http::cors::{Any, CorsLayer};

    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::client_keys::ClientKeyManager;
    use crate::model::config::ToolCompatibilityMode;
    use serde_json::{Value, json};

    async fn assert_error_has_matching_request_id(
        client: &reqwest::Client,
        url: &str,
        auth_header: Option<&str>,
        expected_status: reqwest::StatusCode,
        expected_error_type: &str,
    ) {
        let mut req = client.post(url).json(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 16,
            "messages": [{"role": "user", "content": "hi"}]
        }));
        if let Some(auth) = auth_header {
            req = req.header("authorization", auth);
        }
        let response = req.send().await.unwrap();
        assert_eq!(response.status(), expected_status);
        let header_id = response
            .headers()
            .get("request-id")
            .expect("missing request-id header")
            .to_str()
            .unwrap()
            .to_string();
        assert!(header_id.starts_with("req_011") && header_id.len() == 28, "{header_id}");

        let body: Value = response.json().await.unwrap();
        assert_eq!(body["type"], "error");
        assert_eq!(body["error"]["type"], expected_error_type);
        assert_eq!(body["request_id"], header_id);
    }

    #[tokio::test]
    async fn auth_middleware_error_responses_include_matching_request_id_header() {
        let client_keys = Arc::new(ClientKeyManager::new());
        let limited = client_keys.create("limited".into(), None, None);
        assert!(client_keys.set_max_credits(limited.id, Some(0.0)));

        let state = AppState::new(false, ToolCompatibilityMode::Raw).with_usage(
            Some(client_keys),
            None,
            None,
        );
        let app = super::super::router::create_router_with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let messages_url = format!("{base_url}/v1/messages");
        let cc_url = format!("{base_url}/cc/v1/messages");

        assert_error_has_matching_request_id(
            &client,
            &messages_url,
            None,
            reqwest::StatusCode::UNAUTHORIZED,
            "authentication_error",
        )
        .await;
        assert_error_has_matching_request_id(
            &client,
            &cc_url,
            None,
            reqwest::StatusCode::UNAUTHORIZED,
            "authentication_error",
        )
        .await;
        assert_error_has_matching_request_id(
            &client,
            &messages_url,
            Some("Bearer sk-wrong-key"),
            reqwest::StatusCode::UNAUTHORIZED,
            "authentication_error",
        )
        .await;
        assert_error_has_matching_request_id(
            &client,
            &messages_url,
            Some(&format!("Bearer {}", limited.key)),
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_error",
        )
        .await;

        server.abort();
    }
}
