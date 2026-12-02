//! Anthropic API 路由配置

use std::sync::Arc;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    middleware,
    routing::{get, post},
};

use crate::admin::client_keys::SharedClientKeyManager;
use crate::admin::trace_db::SharedTraceStore;
use crate::admin::usage_stats::{SharedAggregator, SharedRecorder};
use crate::kiro::provider::KiroProvider;
use crate::model::config::ToolCompatibilityMode;
use crate::model::config::SharedBillingPrices;

use super::{
    cache_metering::SharedCacheMeter,
    claude_wire::into_claude_wire,
    handlers::{count_tokens, get_models, post_messages_cc_route, post_messages_route},
    middleware::{AppState, auth_middleware, cors_layer},
    openai::post_chat_completions,
    responses::post_responses,
};

/// 请求体最大大小限制 (50MB)
const MAX_BODY_SIZE: usize = 50 * 1024 * 1024;

/// 创建带有 KiroProvider 的 Anthropic API 路由
///
/// 给嵌入到其他 Rust 项目的下游使用者预留的扩展点。
#[allow(dead_code)]
pub fn create_router_with_provider(
    kiro_provider: Option<KiroProvider>,
    extract_thinking: bool,
    tool_compatibility_mode: ToolCompatibilityMode,
) -> Router {
    create_router(
        kiro_provider,
        extract_thinking,
        tool_compatibility_mode,
        None,
        None,
        None,
        None,
        None,
        None,
    )
}

/// 创建 Anthropic API 路由（供 main.rs 使用）
#[allow(dead_code, clippy::too_many_arguments)]
pub fn create_router(
    kiro_provider: Option<KiroProvider>,
    extract_thinking: bool,
    tool_compatibility_mode: ToolCompatibilityMode,
    client_keys: Option<SharedClientKeyManager>,
    usage_recorder: Option<SharedRecorder>,
    usage_aggregator: Option<SharedAggregator>,
    cache_meter: Option<SharedCacheMeter>,
    trace_store: Option<SharedTraceStore>,
    custom_headers: Option<crate::model::custom_headers::CustomHeadersManager>,
) -> Router {
    create_router_with_shared_provider(
        kiro_provider.map(Arc::new),
        extract_thinking,
        tool_compatibility_mode,
        client_keys,
        usage_recorder,
        usage_aggregator,
        cache_meter,
        trace_store,
        custom_headers,
    )
}

/// 创建共享 KiroProvider 的路由，供主程序同时挂载 API 与 Admin 控制面。
#[allow(dead_code, clippy::too_many_arguments)]
pub fn create_router_with_shared_provider(
    kiro_provider: Option<Arc<KiroProvider>>,
    extract_thinking: bool,
    tool_compatibility_mode: ToolCompatibilityMode,
    client_keys: Option<SharedClientKeyManager>,
    usage_recorder: Option<SharedRecorder>,
    usage_aggregator: Option<SharedAggregator>,
    cache_meter: Option<SharedCacheMeter>,
    trace_store: Option<SharedTraceStore>,
    custom_headers: Option<crate::model::custom_headers::CustomHeadersManager>,
) -> Router {
    create_router_with_shared_provider_and_billing_prices(
        kiro_provider,
        extract_thinking,
        tool_compatibility_mode,
        client_keys,
        usage_recorder,
        usage_aggregator,
        cache_meter,
        trace_store,
        std::collections::HashMap::new(),
        custom_headers,
    )
}

/// 创建共享 Provider 的路由，并注入模型 token 价格表。
#[allow(dead_code, clippy::too_many_arguments)]
pub fn create_router_with_shared_provider_and_billing_prices(
    kiro_provider: Option<Arc<KiroProvider>>,
    extract_thinking: bool,
    tool_compatibility_mode: ToolCompatibilityMode,
    client_keys: Option<SharedClientKeyManager>,
    usage_recorder: Option<SharedRecorder>,
    usage_aggregator: Option<SharedAggregator>,
    cache_meter: Option<SharedCacheMeter>,
    trace_store: Option<SharedTraceStore>,
    billing_prices: std::collections::HashMap<String, crate::model::config::BillingPrice>,
    custom_headers: Option<crate::model::custom_headers::CustomHeadersManager>,
) -> Router {
    create_router_with_shared_provider_and_shared_billing_prices(
        kiro_provider,
        extract_thinking,
        tool_compatibility_mode,
        client_keys,
        usage_recorder,
        usage_aggregator,
        cache_meter,
        trace_store,
        Arc::new(parking_lot::RwLock::new(billing_prices)),
        custom_headers,
    )
}

/// 创建共享 Provider 路由，并与 Admin 共用可热更新的模型价格表。
#[allow(dead_code, clippy::too_many_arguments)]
pub fn create_router_with_shared_provider_and_shared_billing_prices(
    kiro_provider: Option<Arc<KiroProvider>>,
    extract_thinking: bool,
    tool_compatibility_mode: ToolCompatibilityMode,
    client_keys: Option<SharedClientKeyManager>,
    usage_recorder: Option<SharedRecorder>,
    usage_aggregator: Option<SharedAggregator>,
    cache_meter: Option<SharedCacheMeter>,
    trace_store: Option<SharedTraceStore>,
    billing_prices: SharedBillingPrices,
    custom_headers: Option<crate::model::custom_headers::CustomHeadersManager>,
) -> Router {
    let mut state = AppState::new(extract_thinking, tool_compatibility_mode);
    if let Some(provider) = kiro_provider {
        state = state.with_shared_kiro_provider(provider);
    }
    state = state.with_usage(client_keys, usage_recorder, usage_aggregator);
    state = state.with_cache_meter(cache_meter);
    state = state.with_trace_store(trace_store);
    state = state.with_shared_billing_prices(billing_prices);
    state = state.with_custom_headers(custom_headers);
    create_router_with_state(state)
}

/// 基于已构造好的 [`AppState`] 创建 Anthropic API 路由（供需要注入可选热重载管理器的场景使用）。
pub fn create_router_with_state(state: AppState) -> Router {
    // 需要认证的 /v1 路由
    // Messages 端点的响应经 `claude_wire` 整形后再发给客户端；OpenAI / Responses
    // 端点在内部复用 post_messages，拿到的是未整形的输出。
    let v1_routes = Router::new()
        .route("/models", get(get_models))
        .route(
            "/messages",
            post(post_messages_route).layer(middleware::map_response(into_claude_wire)),
        )
        .route("/messages/count_tokens", post(count_tokens))
        .route("/chat/completions", post(post_chat_completions))
        .route("/responses", post(post_responses))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    // 需要认证的 /cc/v1 路由（Claude Code 兼容端点）
    // 与 /v1 的区别：流式内容即时发送，最终用量由 message_delta 更正
    let cc_v1_routes = Router::new()
        .route(
            "/messages",
            post(post_messages_cc_route).layer(middleware::map_response(into_claude_wire)),
        )
        .route("/messages/count_tokens", post(count_tokens))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new()
        .nest("/v1", v1_routes)
        .nest("/cc/v1", cc_v1_routes)
        .layer(cors_layer())
        .layer(DefaultBodyLimit::max(MAX_BODY_SIZE))
        .with_state(state)
}
