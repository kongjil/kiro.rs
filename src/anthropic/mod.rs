//! Anthropic API 兼容服务模块
//!
//! 提供与 Anthropic Claude API 兼容的 HTTP 服务端点。
//!
//! # 支持的端点
//!
//! ## 标准端点 (/v1)
//! - `GET /v1/models` - 获取可用模型列表
//! - `POST /v1/messages` - 创建消息（对话）
//! - `POST /v1/messages/count_tokens` - 计算 token 数量
//!
//! ## Claude Code 兼容端点 (/cc/v1)
//! - `POST /cc/v1/messages` - 创建消息（流式内容即时发送，最终用量由 message_delta 更正，确保 input_tokens 准确）
//! - `POST /cc/v1/messages/count_tokens` - 计算 token 数量（与 /v1 相同）
//!
//! # 使用示例
//! ```rust,ignore
//! use kiro_rs::anthropic;
//!
//! let app = anthropic::create_router("your-api-key");
//! let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
//! axum::serve(listener, app).await?;
//! ```

pub mod cache_metering;
pub mod billing;
mod claude_wire;
pub(crate) mod converter;
mod echo_guard;
mod handlers;
pub(crate) mod identity_shield;
pub(crate) mod ids;
pub(crate) mod middleware;
mod openai;
mod pdf_text;
mod probe_router;
mod prompt_cache_stability;
mod responses;
pub(crate) mod router;
mod structured_output;
mod structured_rewrite;
pub mod stream;
mod truncation;
mod typed_tools;
pub mod types;
mod webfetch;
mod websearch;
mod websearch_loop;

#[cfg(test)]
mod gateway_tests;

#[cfg(test)]
mod live_tool_tests;

#[cfg(test)]
mod tool_stream_tests;

#[cfg(test)]
mod wire_probe_tests;

// `create_router_with_provider` 是公开扩展点（允许外部以自定义 provider 构造路由），
// 项目内默认走 `create_router_with_shared_provider`，因此本身不会触发该函数。
#[allow(unused_imports)]
pub use router::create_router_with_provider;
#[allow(unused_imports)]
pub use router::{create_router, create_router_with_shared_provider};
#[allow(unused_imports)]
pub use router::create_router_with_shared_provider_and_billing_prices;
#[allow(unused_imports)]
pub use router::create_router_with_shared_provider_and_shared_billing_prices;
#[allow(unused_imports)]
pub use router::create_router_with_state;
