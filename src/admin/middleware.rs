//! Admin API 中间件

use std::sync::Arc;

use parking_lot::RwLock;

use axum::{
    body::Body,
    extract::State,
    http::{HeaderValue, Request, StatusCode, header::RETRY_AFTER},
    middleware::Next,
    response::{IntoResponse, Json, Response},
};

use super::auth_throttle::{AdminAuthThrottle, AuthThrottleVerdict, extract_client_ip};
use super::client_keys::SharedClientKeyManager;
use super::groups::SharedGroupManager;
use super::service::AdminService;
use super::types::AdminErrorResponse;
use super::usage_stats::SharedAggregator;
use super::trace_db::SharedTraceStore;
use crate::common::auth;

/// Admin API 共享状态
#[derive(Clone)]
pub struct AdminState {
    /// 登录API密钥（管理面板登录用，运行时可修改）
    pub admin_api_key: Arc<RwLock<String>>,
    /// Admin 服务
    pub service: Arc<AdminService>,
    /// 客户端 Key 管理器（与 anthropic 路由共享）
    pub client_keys: SharedClientKeyManager,
    /// 用量聚合器（与 anthropic 路由共享）
    pub usage_aggregator: SharedAggregator,
    /// 请求链路追踪存储（与 anthropic 路由共享）
    pub trace_store: SharedTraceStore,
    /// 账号分组注册表（持久化到 groups.json）
    pub groups: SharedGroupManager,
    /// Admin API 按来源 IP 防爆破限流器
    pub auth_throttle: Arc<AdminAuthThrottle>,
}

impl AdminState {
    pub fn new(
        admin_api_key: impl Into<String>,
        service: AdminService,
        client_keys: SharedClientKeyManager,
        usage_aggregator: SharedAggregator,
        trace_store: SharedTraceStore,
        groups: SharedGroupManager,
    ) -> Self {
        Self {
            admin_api_key: Arc::new(RwLock::new(admin_api_key.into())),
            service: Arc::new(service),
            client_keys,
            usage_aggregator,
            trace_store,
            groups,
            auth_throttle: Arc::new(AdminAuthThrottle::new()),
        }
    }
}

/// Admin API 认证中间件 — 校验登录API密钥（adminApiKey）并执行按 IP 防爆破限流
pub async fn admin_auth_middleware(
    State(state): State<AdminState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let client_ip = extract_client_ip(&request);
    let api_key = auth::extract_api_key(&request);
    let current_key = state.admin_api_key.read().clone();

    match state
        .auth_throttle
        .verify_and_record(client_ip, api_key.as_deref(), |key| {
            auth::constant_time_eq(key, &current_key)
        }) {
        AuthThrottleVerdict::Allowed => next.run(request).await,
        AuthThrottleVerdict::Unauthorized => {
            let error = AdminErrorResponse::authentication_error();
            (StatusCode::UNAUTHORIZED, Json(error)).into_response()
        }
        AuthThrottleVerdict::Locked { retry_after_secs } => {
            let error = AdminErrorResponse::new(
                "rate_limit_error",
                format!(
                    "认证失败次数过多，来源 IP 已临时锁定，请 {} 秒后重试",
                    retry_after_secs
                ),
            );
            let mut resp = (StatusCode::TOO_MANY_REQUESTS, Json(error)).into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            resp
        }
    }
}
