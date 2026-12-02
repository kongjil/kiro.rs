//! Anthropic 风格的标识符生成
//!
//! 真实 Claude API 返回的 id 形如 `msg_01` / `toolu_01` / `srvtoolu_01` 前缀加
//! 22 位 base62 字符；thinking 块的 `signature` 是一段 base64 编码的不透明字节。
//! 这里统一生成这些格式，避免客户端看到 uuid 或占位符这类明显的代理痕迹。

use std::sync::OnceLock;

use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// 前缀之后的随机部分长度（与官方 id 一致）
const ID_BODY_LEN: usize = 22;

fn random_base62(len: usize) -> String {
    (0..len)
        .map(|_| BASE62[fastrand::usize(..BASE62.len())] as char)
        .collect()
}

fn prefixed(prefix: &str) -> String {
    format!("{}{}", prefix, random_base62(ID_BODY_LEN))
}

/// `msg_01...` 消息 id
pub fn message_id() -> String {
    prefixed("msg_01")
}

/// `toolu_01...` 客户端工具调用 id
pub fn tool_use_id() -> String {
    prefixed("toolu_01")
}

/// `srvtoolu_01...` 服务端工具（web_search）调用 id
pub fn server_tool_use_id() -> String {
    prefixed("srvtoolu_01")
}

/// `req_011...` 请求 id（错误响应体中的 `request_id`）
pub fn request_id() -> String {
    format!("req_011{}", random_base62(ID_BODY_LEN - 1))
}

/// 把上游（Kiro）给出的 toolUseId 映射为 Anthropic 风格的 id。
///
/// 映射是确定性的：同一个上游 id 永远得到同一个 `toolu_01...`，因此客户端在
/// 下一轮把 tool_result 带回来时，转换历史得到的 id 仍然前后一致。已是
/// Anthropic 风格的 id 原样保留。
pub fn tool_use_id_from_upstream(upstream_id: &str) -> String {
    if upstream_id.starts_with("toolu_") || upstream_id.starts_with("srvtoolu_") {
        return upstream_id.to_string();
    }
    let digest = Sha256::digest(upstream_id.as_bytes());
    let body: String = digest
        .iter()
        .take(ID_BODY_LEN)
        .map(|b| BASE62[(*b as usize) % BASE62.len()] as char)
        .collect();
    format!("toolu_01{}", body)
}

const SYNTHETIC_SIG_TAG_LEN: usize = 16;

fn synthetic_signature_secret() -> &'static [u8; 32] {
    static SECRET: OnceLock<[u8; 32]> = OnceLock::new();
    SECRET.get_or_init(|| {
        let mut key = [0u8; 32];
        for b in &mut key {
            *b = fastrand::u8(..);
        }
        key
    })
}

fn compute_synthetic_tag(body: &[u8]) -> [u8; SYNTHETIC_SIG_TAG_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(synthetic_signature_secret());
    hasher.update(body);
    let digest = hasher.finalize();
    let mut tag = [0u8; SYNTHETIC_SIG_TAG_LEN];
    tag.copy_from_slice(&digest[..SYNTHETIC_SIG_TAG_LEN]);
    tag
}

/// 生成 thinking 块的 `signature`。
///
/// 官方签名是加密后的 protobuf 字节再 base64 编码，客户端只透传、不解析。
/// 这里按相同的外形（字段 2 的 length-delimited 字节串）生成随机内容，末尾附带进程内
/// 密钥计算的伪随机鉴别标签：对外部观察者与纯随机字节不可区分，同时转换器在下一轮回放时
/// 可识别出本网关合成的签名而不误作为上游真实签名发给 Kiro。
pub fn thinking_signature() -> String {
    let payload_len = fastrand::usize(200..=400);
    let nonce_len = payload_len - SYNTHETIC_SIG_TAG_LEN;
    let mut bytes = Vec::with_capacity(payload_len + 4);
    bytes.push(0x12);
    let mut len = payload_len;
    loop {
        let byte = (len & 0x7f) as u8;
        len >>= 7;
        if len == 0 {
            bytes.push(byte);
            break;
        }
        bytes.push(byte | 0x80);
    }
    let header_len = bytes.len();
    bytes.extend((0..nonce_len).map(|_| fastrand::u8(..)));
    let tag = compute_synthetic_tag(&bytes[header_len..]);
    bytes.extend_from_slice(&tag);
    STANDARD.encode(bytes)
}

/// 判断 `signature` 是否为网关本地合成的占位签名（含旧版文本占位符与 `thinking_signature()`）。
pub fn is_synthetic_thinking_signature(signature: &str) -> bool {
    let trimmed = signature.trim();
    if trimmed == super::stream::THINKING_SIGNATURE_PLACEHOLDER {
        return true;
    }
    let Ok(bytes) = STANDARD.decode(trimmed) else {
        return false;
    };
    if bytes.first().copied() != Some(0x12) {
        return false;
    }
    let mut idx = 1usize;
    let mut payload_len = 0usize;
    let mut shift = 0u32;
    loop {
        let Some(&byte) = bytes.get(idx) else {
            return false;
        };
        idx += 1;
        payload_len |= ((byte & 0x7f) as usize) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 28 {
            return false;
        }
    }
    let payload = &bytes[idx..];
    if payload.len() != payload_len || payload.len() <= SYNTHETIC_SIG_TAG_LEN {
        return false;
    }
    let (nonce, tag) = payload.split_at(payload.len() - SYNTHETIC_SIG_TAG_LEN);
    let expected = compute_synthetic_tag(nonce);
    bool::from(tag.ct_eq(&expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_anthropic_id(id: &str, prefix: &str) {
        assert!(id.starts_with(prefix), "{id} should start with {prefix}");
        let body = &id[prefix.len()..];
        assert_eq!(body.len(), ID_BODY_LEN, "{id}");
        assert!(body.bytes().all(|b| b.is_ascii_alphanumeric()), "{id}");
    }

    #[test]
    fn generated_ids_use_anthropic_shape() {
        assert_anthropic_id(&message_id(), "msg_01");
        assert_anthropic_id(&tool_use_id(), "toolu_01");
        assert_anthropic_id(&server_tool_use_id(), "srvtoolu_01");
        let req = request_id();
        assert!(req.starts_with("req_011") && req.len() == 28, "{req}");
        assert_ne!(message_id(), message_id());
    }

    #[test]
    fn upstream_tool_ids_map_deterministically() {
        let a = tool_use_id_from_upstream("tooluse_abc123");
        assert_anthropic_id(&a, "toolu_01");
        assert_eq!(a, tool_use_id_from_upstream("tooluse_abc123"));
        assert_ne!(a, tool_use_id_from_upstream("tooluse_abc124"));
        assert_eq!(
            tool_use_id_from_upstream("toolu_01AbCdEf"),
            "toolu_01AbCdEf"
        );
        assert_eq!(
            tool_use_id_from_upstream("srvtoolu_01xyz"),
            "srvtoolu_01xyz"
        );
    }

    #[test]
    fn thinking_signature_is_base64_with_protobuf_header() {
        let sig = thinking_signature();
        let bytes = STANDARD.decode(&sig).expect("valid base64");
        assert_eq!(bytes[0], 0x12);
        assert!(bytes.len() > 200);
        assert_ne!(sig, thinking_signature());
        assert!(is_synthetic_thinking_signature(&sig));
        assert!(is_synthetic_thinking_signature(
            super::super::stream::THINKING_SIGNATURE_PLACEHOLDER
        ));
        assert!(!is_synthetic_thinking_signature("real-upstream-signature"));
    }
}
