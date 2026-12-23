//! Kiro CLI 端点（Amazon Q for CLI）
//!
//! 对应 Kiro CLI / Amazon Q for CLI 使用的 AWS JSON 协议端点：
//! - URL: `https://{host}/`（根路径 + x-amz-target 头），`host` 由 `config.apiDomain` 决定
//! - Content-Type: `application/x-amz-json-1.0`
//! - User-Agent: aws-sdk-rust 格式
//! - 请求体 origin: `KIRO_CLI`
//!
//! 适用于使用 `ksk_` 前缀 API Key 的凭据。

use reqwest::RequestBuilder;

use super::{KiroEndpoint, RequestContext};
use crate::kiro::model::requests::conversation::EnvState;

pub const CLI_ENDPOINT_NAME: &str = "cli";

pub struct CliEndpoint;

impl CliEndpoint {
    pub fn new() -> Self {
        Self
    }

    fn host(&self, ctx: &RequestContext<'_>) -> String {
        ctx.runtime_host()
    }

    fn user_agent(&self, ctx: &RequestContext<'_>) -> String {
        format!(
            "aws-sdk-rust/1.3.15 ua/2.1 api/codewhispererstreaming/0.1.14474 os/{} lang/rust/1.92.0 md/appVersion-{} app/AmazonQ-For-CLI",
            ctx.config.system_version,
            ctx.config.kiro_version,
        )
    }

    fn x_amz_user_agent(&self, ctx: &RequestContext<'_>) -> String {
        format!(
            "aws-sdk-rust/1.3.15 ua/2.1 api/codewhispererstreaming/0.1.14474 os/{} lang/rust/1.92.0 m/F app/AmazonQ-For-CLI",
            ctx.config.system_version,
        )
    }
}

impl Default for CliEndpoint {
    fn default() -> Self {
        Self::new()
    }
}

impl KiroEndpoint for CliEndpoint {
    fn name(&self) -> &'static str {
        CLI_ENDPOINT_NAME
    }

    fn content_type(&self) -> &'static str {
        "application/x-amz-json-1.0"
    }

    fn api_url(&self, ctx: &RequestContext<'_>) -> String {
        format!("https://{}/", self.host(ctx))
    }

    fn mcp_url(&self, ctx: &RequestContext<'_>) -> String {
        format!("https://{}/mcp", self.host(ctx))
    }

    fn decorate_api(&self, req: RequestBuilder, ctx: &RequestContext<'_>) -> RequestBuilder {
        let mut req = req
            .header(
                "x-amz-target",
                "AmazonCodeWhispererStreamingService.GenerateAssistantResponse",
            )
            .header("x-amzn-codewhisperer-optout", "false")
            .header("x-amz-user-agent", self.x_amz_user_agent(ctx))
            .header("user-agent", self.user_agent(ctx))
            .header("host", self.host(ctx))
            .header("amz-sdk-invocation-id", ctx.invocation_id)
            .header(
                "amz-sdk-request",
                format!("attempt={}; max={}", ctx.sdk_attempt.max(1), ctx.sdk_max_attempts.max(1)),
            )
            .header("Authorization", format!("Bearer {}", ctx.token));

        if let Some(token_type) = ctx.credentials.token_type_header() {
            req = req.header("tokentype", token_type);
        }
        req
    }

    fn decorate_mcp(&self, req: RequestBuilder, ctx: &RequestContext<'_>) -> RequestBuilder {
        let mut req = req
            .header("x-amz-user-agent", self.x_amz_user_agent(ctx))
            .header("user-agent", self.user_agent(ctx))
            .header("host", self.host(ctx))
            .header("amz-sdk-invocation-id", ctx.invocation_id)
            .header(
                "amz-sdk-request",
                format!("attempt={}; max={}", ctx.sdk_attempt.max(1), ctx.sdk_max_attempts.max(1)),
            )
            .header("Authorization", format!("Bearer {}", ctx.token));

        // 上游 MCP 同样强制要求 profileArn（缺失 → 400 profileArn is required），
        // 与对话请求一致：BuilderID 占位符账号也要带上占位符
        if let Some(arn) = ctx.credentials.streaming_profile_arn() {
            req = req.header("x-amzn-kiro-profile-arn", arn);
        }
        if let Some(token_type) = ctx.credentials.token_type_header() {
            req = req.header("tokentype", token_type);
        }
        req
    }

    fn transform_api_body(&self, body: &str, ctx: &RequestContext<'_>) -> String {
        // OAuth 凭据走 CLI 协议时上游要求 profileArn；API Key 凭据 streaming_profile_arn() 为 None，不注入。
        // CLI 端点按当前凭据 machineId 注入独立稳定的 envState（IDE 端点不携带该字段）。
        // 合并为单次 JSON 解析与序列化，避免全局字符串替换误改用户提示词或工具参数正文。
        let env = EnvState::for_system_and_machine(&ctx.config.system_version, ctx.machine_id);
        set_origin_kiro_cli_with_env_and_profile(
            body,
            Some(&env),
            ctx.credentials.streaming_profile_arn().as_deref(),
        )
    }
}

/// 将请求体转换为 KIRO_CLI 格式（结构化 JSON 修改，绝不误伤用户消息/工具参数中的同名文本）：
/// 1. 仅在 `currentMessage.userInputMessage.origin` 与 `history[*].userInputMessage.origin`
///    处将 `"AI_EDITOR"` 替换为 `"KIRO_CLI"`
/// 2. 移除 `conversationState.agentContinuationId`（Kiro CLI 不发送此字段）
/// 3. 移除 `history` 中用户消息的 `modelId`（Kiro CLI 不在历史消息里发送此字段）
/// 4. 若提供 `env`，为 `currentMessage` 与 `history` 用户消息注入 CLI 必填的 `envState`
/// 5. 若提供 `profile_arn`（非空），写入顶层 `profileArn`
fn set_origin_kiro_cli_with_env_and_profile(
    body: &str,
    env: Option<&EnvState>,
    profile_arn: Option<&str>,
) -> String {
    let Ok(mut json) = serde_json::from_str::<serde_json::Value>(body) else {
        return body.to_string();
    };

    let env_val = env.and_then(|e| serde_json::to_value(e).ok());

    if let Some(arn) = profile_arn.filter(|s| !s.is_empty())
        && let Some(root) = json.as_object_mut()
    {
        root.insert(
            "profileArn".to_string(),
            serde_json::Value::String(arn.to_string()),
        );
    }

    if let Some(state) = json.get_mut("conversationState").and_then(|v| v.as_object_mut()) {
        state.remove("agentContinuationId");

        if let Some(user_input) = state
            .get_mut("currentMessage")
            .and_then(|v| v.get_mut("userInputMessage"))
            .and_then(|v| v.as_object_mut())
        {
            if user_input.get("origin").and_then(|v| v.as_str()) == Some("AI_EDITOR") {
                user_input.insert(
                    "origin".to_string(),
                    serde_json::Value::String("KIRO_CLI".to_string()),
                );
            }
            if let Some(ref ev) = env_val {
                let ctx_obj = user_input
                    .entry("userInputMessageContext")
                    .or_insert_with(|| serde_json::json!({}));
                if let Some(ctx_map) = ctx_obj.as_object_mut() {
                    ctx_map.insert("envState".to_string(), ev.clone());
                }
            }
        }

        if let Some(history) = state.get_mut("history").and_then(|v| v.as_array_mut()) {
            for msg in history.iter_mut() {
                if let Some(user_input) = msg
                    .get_mut("userInputMessage")
                    .and_then(|v| v.as_object_mut())
                {
                    if user_input.get("origin").and_then(|v| v.as_str()) == Some("AI_EDITOR") {
                        user_input.insert(
                            "origin".to_string(),
                            serde_json::Value::String("KIRO_CLI".to_string()),
                        );
                    }
                    user_input.remove("modelId");
                    if let Some(ref ev) = env_val {
                        let ctx_obj = user_input
                            .entry("userInputMessageContext")
                            .or_insert_with(|| serde_json::json!({}));
                        if let Some(ctx_map) = ctx_obj.as_object_mut() {
                            ctx_map.insert("envState".to_string(), ev.clone());
                        }
                    }
                }
            }
        }
    }

    serde_json::to_string(&json).unwrap_or_else(|_| body.to_string())
}

#[cfg(test)]
fn set_origin_kiro_cli_with_env(body: &str, env: Option<&EnvState>) -> String {
    set_origin_kiro_cli_with_env_and_profile(body, env, None)
}

#[cfg(test)]
fn set_origin_kiro_cli(body: &str) -> String {
    set_origin_kiro_cli_with_env(body, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_set_origin_kiro_cli_current_message() {
        let body = r#"{"conversationState":{"currentMessage":{"userInputMessage":{"content":"hi","origin":"AI_EDITOR"}}}}"#;
        let result = set_origin_kiro_cli(body);
        assert!(result.contains("\"origin\":\"KIRO_CLI\""));
        assert!(!result.contains("\"origin\":\"AI_EDITOR\""));
    }

    #[test]
    fn test_set_origin_kiro_cli_history() {
        let body = r#"{"conversationState":{"history":[{"userInputMessage":{"content":"hi","origin":"AI_EDITOR"}},{"userInputMessage":{"content":"hello","origin":"AI_EDITOR"}}],"currentMessage":{"userInputMessage":{"origin":"AI_EDITOR"}}}}"#;
        let result = set_origin_kiro_cli(body);
        assert!(!result.contains("\"origin\":\"AI_EDITOR\""));
        assert_eq!(result.matches("\"origin\":\"KIRO_CLI\"").count(), 3);
    }

    #[test]
    fn test_set_origin_kiro_cli_no_origin() {
        let body = r#"{"conversationState":{}}"#;
        assert_eq!(set_origin_kiro_cli(body), r#"{"conversationState":{}}"#);
    }

    #[test]
    fn test_cli_injects_per_machine_env_state() {
        let body = r#"{"conversationState":{"currentMessage":{"userInputMessage":{"content":"hi","origin":"AI_EDITOR","userInputMessageContext":{}}},"history":[{"userInputMessage":{"content":"sys","origin":"AI_EDITOR","userInputMessageContext":{}}}]}}"#;
        let env_a = EnvState::for_system_and_machine("macos", "aaaa1111aaaa1111");
        let env_b = EnvState::for_system_and_machine("macos", "bbbb9999cccc7777");
        let res_a = set_origin_kiro_cli_with_env(body, Some(&env_a));
        let parsed: serde_json::Value = serde_json::from_str(&res_a).unwrap();
        assert_eq!(
            parsed["conversationState"]["currentMessage"]["userInputMessage"]
                ["userInputMessageContext"]["envState"]["operatingSystem"],
            "macos"
        );
        assert_eq!(
            parsed["conversationState"]["history"][0]["userInputMessage"]
                ["userInputMessageContext"]["envState"]["currentWorkingDirectory"],
            env_a.current_working_directory
        );
        assert_ne!(
            env_a.current_working_directory,
            env_b.current_working_directory
        );
    }

    #[test]
    fn test_set_origin_kiro_cli_does_not_corrupt_prompt_or_tool_text() {
        let prompt_literal = r#"keep literal {"origin":"AI_EDITOR"} intact"#;
        let body = serde_json::json!({
            "conversationState": {
                "agentContinuationId": "cont-1",
                "history": [{
                    "userInputMessage": {
                        "content": prompt_literal,
                        "origin": "AI_EDITOR",
                        "modelId": "claude-sonnet-4.5"
                    }
                }],
                "currentMessage": {
                    "userInputMessage": {
                        "content": prompt_literal,
                        "origin": "AI_EDITOR"
                    }
                }
            }
        })
        .to_string();
        let result = set_origin_kiro_cli_with_env_and_profile(
            &body,
            None,
            Some("arn:aws:codewhisperer:us-east-1:123:profile/test"),
        );
        let parsed: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(
            parsed["profileArn"],
            "arn:aws:codewhisperer:us-east-1:123:profile/test"
        );
        assert!(parsed["conversationState"].get("agentContinuationId").is_none());
        assert_eq!(
            parsed["conversationState"]["currentMessage"]["userInputMessage"]["origin"],
            "KIRO_CLI"
        );
        assert_eq!(
            parsed["conversationState"]["currentMessage"]["userInputMessage"]["content"],
            prompt_literal
        );
        assert_eq!(
            parsed["conversationState"]["history"][0]["userInputMessage"]["origin"],
            "KIRO_CLI"
        );
        assert_eq!(
            parsed["conversationState"]["history"][0]["userInputMessage"]["content"],
            prompt_literal
        );
        assert!(
            parsed["conversationState"]["history"][0]["userInputMessage"]
                .get("modelId")
                .is_none()
        );
    }
}
