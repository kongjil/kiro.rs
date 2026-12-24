//! Anthropic 风格的标识符生成
//!
//! 真实 Claude API 返回的 id 形如 `msg_01` / `toolu_01` / `srvtoolu_01` 前缀加
//! 22 位 base62 字符；thinking 块的 `signature` 是一段 base64 编码的不透明字节。
//! 这里统一生成这些格式，避免客户端看到 uuid 或占位符这类明显的代理痕迹。

use std::path::Path;
use std::sync::OnceLock;

use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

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
    if let Some(rest) = upstream_id.strip_prefix("toolu_bdrk_") {
        if rest.starts_with("01")
            && rest.len() > 2
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return format!("toolu_{rest}");
        }
        // 空后缀或非标准 Bedrock 形态继续走下方确定性 SHA-256 -> `toolu_01...`，绝不漏出 `toolu_bdrk_`
    } else if upstream_id.starts_with("toolu_") || upstream_id.starts_with("srvtoolu_") {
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

const GATEWAY_SECRET_FILENAME: &str = ".gateway_secret.key";
const SIG_NONCE_HEAD_LEN: usize = 16;
const SIG_ANCHOR_LEN: usize = 12;
const SIG_MID_NONCE_LEN: usize = 32;
const SIG_MAC_LEN: usize = 16;
const MIN_PROTOBUF_SIG_PAYLOAD_LEN: usize = 64;
const MIN_SYNTHETIC_SIG_PAYLOAD_LEN: usize =
    SIG_NONCE_HEAD_LEN + SIG_ANCHOR_LEN + SIG_MID_NONCE_LEN + SIG_ANCHOR_LEN + SIG_MAC_LEN;

const WS_ENC_VERSION: u8 = 0x01;
const WS_ENC_NONCE_LEN: usize = 16;
const WRAPPED_UPSTREAM_SIG_MAGIC: &[u8; 4] = b"KRS2";
const WRAPPED_PURE_CLAUDE_SIG_MAGIC: &[u8; 4] = b"KRS3";
const MIN_SYNTHETIC_MID_LEN: usize =
    MIN_SYNTHETIC_SIG_PAYLOAD_LEN - (SIG_NONCE_HEAD_LEN + SIG_ANCHOR_LEN + SIG_ANCHOR_LEN + SIG_MAC_LEN);
const WS_ENC_MAC_LEN: usize = 16;
const WS_ENC_MIN_FRAME_LEN: usize = 52;

static GATEWAY_SECRET: OnceLock<[u8; 32]> = OnceLock::new();

fn random_secret_bytes() -> [u8; 32] {
    let mut key = [0u8; 32];
    for b in &mut key {
        *b = fastrand::u8(..);
    }
    key
}

fn load_or_create_secret_in_dir(dir: &Path) -> Option<[u8; 32]> {
    let path = dir.join(GATEWAY_SECRET_FILENAME);
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(decoded) = hex::decode(raw.trim())
        && let Ok(arr) = <[u8; 32]>::try_from(decoded.as_slice())
    {
        return Some(arr);
    }
    if std::fs::create_dir_all(dir).is_err() {
        return None;
    }
    let generated = random_secret_bytes();
    let encoded = hex::encode(generated);
    let tmp = dir.join(format!("{GATEWAY_SECRET_FILENAME}.tmp"));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).truncate(true).write(true).mode(0o600);
        if let Ok(mut file) = opts.open(&tmp)
            && file.write_all(encoded.as_bytes()).is_ok()
            && std::fs::rename(&tmp, &path).is_ok()
        {
            return Some(generated);
        }
        let _ = std::fs::remove_file(&tmp);
    }
    #[cfg(not(unix))]
    {
        if std::fs::write(&tmp, encoded.as_bytes()).is_ok()
            && std::fs::rename(&tmp, &path).is_ok()
        {
            return Some(generated);
        }
        let _ = std::fs::remove_file(&tmp);
    }
    None
}

/// 从 `config.json` 所在目录加载或持久化 32 字节网关签名密钥种子，确保服务重启后
/// 历史会话的 `thinking.signature` 与 `web_search_result.encrypted_content` 仍能验签/解密。
pub fn init_gateway_secret_from_config_path(config_path: &Path) {
    if GATEWAY_SECRET.get().is_some() {
        return;
    }
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Some(secret) = load_or_create_secret_in_dir(dir) {
        let _ = GATEWAY_SECRET.set(secret);
    }
}

fn gateway_secret() -> &'static [u8; 32] {
    GATEWAY_SECRET.get_or_init(random_secret_bytes)
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn derive_subkey(domain: &[u8]) -> [u8; 32] {
    hmac_sha256(gateway_secret(), &[domain])
}

fn encode_protobuf_bytes_field2(payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(payload.len() + 4);
    bytes.push(0x12);
    let mut len = payload.len();
    loop {
        let byte = (len & 0x7f) as u8;
        len >>= 7;
        if len == 0 {
            bytes.push(byte);
            break;
        }
        bytes.push(byte | 0x80);
    }
    bytes.extend_from_slice(payload);
    bytes
}

fn decode_protobuf_bytes_field2(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.first().copied() != Some(0x12) {
        return None;
    }
    let mut idx = 1usize;
    let mut payload_len = 0usize;
    let mut shift = 0u32;
    loop {
        let &byte = bytes.get(idx)?;
        idx += 1;
        payload_len |= ((byte & 0x7f) as usize) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 28 {
            return None;
        }
    }
    let payload = bytes.get(idx..)?;
    (payload.len() == payload_len).then_some(payload)
}

/// 历史 `thinking.signature` 的本地鉴别分类结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThinkingSignatureStatus {
    /// 本机签发的合成签名，且双锚点与 `thinking` 正文完整性 MAC 全部校验通过。
    ValidSynthetic,
    /// 识别为本机签发的合成签名（任一来源锚点命中），但载荷或关联 `thinking` 文本已被篡改。
    TamperedSynthetic,
    /// 非本机签发，但符合官方 protobuf field #2 + Base64 线格式外形。
    ForeignProtobuf,
    /// 空串、非法 Base64、缺少 protobuf `0x12 + varint` 头或长度不闭合等畸形签名。
    Malformed,
}

fn build_dual_anchor_thinking_signature(thinking_text: &str, mut mid_payload: Vec<u8>) -> String {
    let issuer_key = derive_subkey(b"kiro-rs:thinking-sig:issuer:v2");
    let mac_key = derive_subkey(b"kiro-rs:thinking-sig:mac:v2");
    let enc_key = derive_subkey(b"kiro-rs:thinking-sig:enc:v2");

    let mut head_nonce = [0u8; SIG_NONCE_HEAD_LEN];
    for b in &mut head_nonce {
        *b = fastrand::u8(..);
    }
    xor_websearch_keystream(&enc_key, &head_nonce, &mut mid_payload);

    let total_len =
        SIG_NONCE_HEAD_LEN + SIG_ANCHOR_LEN + mid_payload.len() + SIG_ANCHOR_LEN + SIG_MAC_LEN;
    let mut payload = Vec::with_capacity(total_len);

    // 1. 头部随机 nonce (16B) + 锚点 A (12B)
    let anchor_a = hmac_sha256(&issuer_key, &[b"A", &head_nonce]);
    payload.extend_from_slice(&head_nonce);
    payload.extend_from_slice(&anchor_a[..SIG_ANCHOR_LEN]);

    // 2. 中部密文载荷 (>=164B) + 锚点 B (12B，绑定前 32B 中部字节)
    let mid_start = payload.len();
    payload.extend_from_slice(&mid_payload);
    let anchor_b = hmac_sha256(
        &issuer_key,
        &[b"B", &payload[mid_start..mid_start + SIG_MID_NONCE_LEN]],
    );
    payload.extend_from_slice(&anchor_b[..SIG_ANCHOR_LEN]);

    // 3. 尾部完整性 MAC (16B，覆盖前面全部载荷 + thinking_text 的 SHA-256)
    let text_hash = Sha256::digest(thinking_text.as_bytes());
    let mac = hmac_sha256(&mac_key, &[&payload, text_hash.as_slice()]);
    payload.extend_from_slice(&mac[..SIG_MAC_LEN]);

    STANDARD.encode(encode_protobuf_bytes_field2(&payload))
}

/// 生成与 `thinking_text` 密码学绑定的同外形合成 `thinking.signature`。
///
/// 采用 `0x12 <varint len> <payload>` 官方 protobuf 字节包裹，内部布置首尾双来源锚点
/// （`anchor_a` / `anchor_b`）以及覆盖全部字节与 `SHA-256(thinking_text)` 的完整性 MAC：
/// - 外部形态与官方随机密文不可区分；
/// - 篡改签名头部、中部、尾部任意字节，或保持签名不变但篡改 `thinking` 原文，均能被精确识别为篡改。
pub fn thinking_signature_for_text(thinking_text: &str) -> String {
    let payload_len = fastrand::usize(220..=380);
    let mid_len =
        payload_len - (SIG_NONCE_HEAD_LEN + SIG_ANCHOR_LEN + SIG_ANCHOR_LEN + SIG_MAC_LEN);
    let mut plain_mid: Vec<u8> = (0..mid_len).map(|_| fastrand::u8(..)).collect();
    // 确保不会撞上封装原生签名的 4 字节魔数头 `KRS2` / `KRS3`
    if plain_mid.starts_with(WRAPPED_UPSTREAM_SIG_MAGIC)
        || plain_mid.starts_with(WRAPPED_PURE_CLAUDE_SIG_MAGIC)
    {
        plain_mid[0] ^= 0xff;
    }
    build_dual_anchor_thinking_signature(thinking_text, plain_mid)
}

fn wrap_magic_thinking_signature(
    magic: &[u8; 4],
    upstream_signature: &str,
    thinking_text: &str,
) -> String {
    let raw = upstream_signature.trim();
    if raw.is_empty() {
        return thinking_signature_for_text(thinking_text);
    }
    let raw_bytes = raw.as_bytes();
    let header_and_body_len = 4 + 4 + raw_bytes.len();
    let target_mid_len = header_and_body_len.max(MIN_SYNTHETIC_MID_LEN + fastrand::usize(8..=32));
    let mut plain_mid = Vec::with_capacity(target_mid_len);
    plain_mid.extend_from_slice(magic);
    plain_mid.extend_from_slice(&(raw_bytes.len() as u32).to_be_bytes());
    plain_mid.extend_from_slice(raw_bytes);
    while plain_mid.len() < target_mid_len {
        plain_mid.push(fastrand::u8(..));
    }
    build_dual_anchor_thinking_signature(thinking_text, plain_mid)
}

fn unwrap_magic_thinking_signature(
    magic: &[u8; 4],
    signature: &str,
    thinking_text: &str,
) -> Option<String> {
    if verify_thinking_signature(signature, thinking_text) != ThinkingSignatureStatus::ValidSynthetic
    {
        return None;
    }
    let bytes = STANDARD.decode(signature.trim()).ok()?;
    let payload = decode_protobuf_bytes_field2(&bytes)?;
    if payload.len() < MIN_SYNTHETIC_SIG_PAYLOAD_LEN {
        return None;
    }
    let enc_key = derive_subkey(b"kiro-rs:thinking-sig:enc:v2");
    let head_nonce = &payload[..SIG_NONCE_HEAD_LEN];
    let mid_start = SIG_NONCE_HEAD_LEN + SIG_ANCHOR_LEN;
    let mid_end = payload.len() - SIG_MAC_LEN - SIG_ANCHOR_LEN;
    let mut plain_mid = payload[mid_start..mid_end].to_vec();
    xor_websearch_keystream(&enc_key, head_nonce, &mut plain_mid);
    if !plain_mid.starts_with(magic) || plain_mid.len() < 8 {
        return None;
    }
    let raw_len = u32::from_be_bytes(plain_mid[4..8].try_into().ok()?) as usize;
    let end = 8usize.checked_add(raw_len)?;
    if raw_len == 0 || end > plain_mid.len() {
        return None;
    }
    String::from_utf8(plain_mid[8..end].to_vec()).ok()
}

/// 将 Kiro 上游原生下发的 Bedrock `reasoning.signature` 加密封装进本机双锚点签名胶囊。
///
/// 适用于本轮 `thinking` 文本未被身份防自曝改写的场景：
/// - 出站签名带本机双锚点与 `thinking_text` HMAC，下一轮在 `strict` 模式下本地可毫秒级验真（篡改必回 `400`，正常回放不误判为外部签名）；
/// - 下一轮通过本地校验后，由 [`unwrap_upstream_thinking_signature`] 解封还原出原始 `upstream_signature` 回传给 Kiro 上游。
pub fn wrap_upstream_thinking_signature(upstream_signature: &str, thinking_text: &str) -> String {
    wrap_magic_thinking_signature(WRAPPED_UPSTREAM_SIG_MAGIC, upstream_signature, thinking_text)
}

/// 若 `signature` 是本机封装的上游原生签名胶囊（`KRS2`）且与 `thinking_text` 完整性校验通过，
/// 解封还原出原始上游 `reasoning.signature`；若为纯本机合成签名、`KRS3` 胶囊或校验不通过则返回 `None`。
pub fn unwrap_upstream_thinking_signature(signature: &str, thinking_text: &str) -> Option<String> {
    unwrap_magic_thinking_signature(WRAPPED_UPSTREAM_SIG_MAGIC, signature, thinking_text)
}

/// 将方案 B 外置纯血 Claude 上游返回的原生 `thinking.signature` 封装进本机 `KRS3` 双锚点签名胶囊：
/// - 下一轮正常编码回到 Kiro（`strict` 验签模式）时，本地验签通过（`ValidSynthetic`），且不会被解封发往 Bedrock；
/// - 若下一轮仍进入方案 B 外置纯血上游，由 [`unwrap_pure_claude_thinking_signature`] 还原原始纯血签名；
/// - 篡改任意字节或 `thinking` 正文仍精确返回 `TamperedSynthetic`（`HTTP 400`）。
pub fn wrap_pure_claude_thinking_signature(pure_signature: &str, thinking_text: &str) -> String {
    wrap_magic_thinking_signature(WRAPPED_PURE_CLAUDE_SIG_MAGIC, pure_signature, thinking_text)
}

/// 解封方案 B 封装的纯血 Claude 原生签名胶囊（`KRS3`）。
pub fn unwrap_pure_claude_thinking_signature(signature: &str, thinking_text: &str) -> Option<String> {
    unwrap_magic_thinking_signature(WRAPPED_PURE_CLAUDE_SIG_MAGIC, signature, thinking_text)
}

/// 生成不绑定特定正文的合成签名（供无正文兜底与旧单测调用）。
#[cfg_attr(not(test), allow(dead_code))]
pub fn thinking_signature() -> String {
    thinking_signature_for_text("")
}

/// 校验历史 `thinking` 块的 `signature` 与 `thinking_text` 是否匹配。
pub fn verify_thinking_signature(signature: &str, thinking_text: &str) -> ThinkingSignatureStatus {
    let trimmed = signature.trim();
    if trimmed.is_empty() || trimmed != signature {
        // 首尾空白或空串均为非法签名
        return ThinkingSignatureStatus::Malformed;
    }
    if trimmed == super::stream::THINKING_SIGNATURE_PLACEHOLDER {
        return ThinkingSignatureStatus::Malformed;
    }
    let Ok(bytes) = STANDARD.decode(trimmed) else {
        return ThinkingSignatureStatus::Malformed;
    };
    let Some(payload) = decode_protobuf_bytes_field2(&bytes) else {
        return ThinkingSignatureStatus::Malformed;
    };
    if payload.len() < MIN_PROTOBUF_SIG_PAYLOAD_LEN {
        return ThinkingSignatureStatus::Malformed;
    }

    if payload.len() >= MIN_SYNTHETIC_SIG_PAYLOAD_LEN {
        let issuer_key = derive_subkey(b"kiro-rs:thinking-sig:issuer:v2");
        let mac_key = derive_subkey(b"kiro-rs:thinking-sig:mac:v2");

        let head_nonce = &payload[..SIG_NONCE_HEAD_LEN];
        let anchor_a = &payload[SIG_NONCE_HEAD_LEN..SIG_NONCE_HEAD_LEN + SIG_ANCHOR_LEN];
        let expected_a = hmac_sha256(&issuer_key, &[b"A", head_nonce]);
        let match_a = bool::from(anchor_a.ct_eq(&expected_a[..SIG_ANCHOR_LEN]));

        let mid_start = SIG_NONCE_HEAD_LEN + SIG_ANCHOR_LEN;
        let anchor_b_start = payload.len() - SIG_MAC_LEN - SIG_ANCHOR_LEN;
        let anchor_b = &payload[anchor_b_start..payload.len() - SIG_MAC_LEN];
        let expected_b = hmac_sha256(
            &issuer_key,
            &[b"B", &payload[mid_start..mid_start + SIG_MID_NONCE_LEN]],
        );
        let match_b = bool::from(anchor_b.ct_eq(&expected_b[..SIG_ANCHOR_LEN]));

        if match_a || match_b {
            let (signed_body, mac_tag) = payload.split_at(payload.len() - SIG_MAC_LEN);
            let text_hash = Sha256::digest(thinking_text.as_bytes());
            let expected_mac = hmac_sha256(&mac_key, &[signed_body, text_hash.as_slice()]);
            let mac_ok = bool::from(mac_tag.ct_eq(&expected_mac[..SIG_MAC_LEN]));
            return if match_a && match_b && mac_ok {
                ThinkingSignatureStatus::ValidSynthetic
            } else {
                ThinkingSignatureStatus::TamperedSynthetic
            };
        }
    }

    ThinkingSignatureStatus::ForeignProtobuf
}

/// 判断 `signature` 是否为网关本地合成的占位签名（含旧版文本占位符与本机双锚点合成签名）。
///
/// 供 `converter.rs` 判断是否不应把该签名作为原生上游签名转发给 Kiro。
pub fn is_synthetic_thinking_signature(signature: &str) -> bool {
    let trimmed = signature.trim();
    if trimmed == super::stream::THINKING_SIGNATURE_PLACEHOLDER {
        return true;
    }
    let Ok(bytes) = STANDARD.decode(trimmed) else {
        return false;
    };
    let Some(payload) = decode_protobuf_bytes_field2(&bytes) else {
        return false;
    };
    if payload.len() < MIN_SYNTHETIC_SIG_PAYLOAD_LEN {
        return false;
    }
    let issuer_key = derive_subkey(b"kiro-rs:thinking-sig:issuer:v2");
    let head_nonce = &payload[..SIG_NONCE_HEAD_LEN];
    let anchor_a = &payload[SIG_NONCE_HEAD_LEN..SIG_NONCE_HEAD_LEN + SIG_ANCHOR_LEN];
    let expected_a = hmac_sha256(&issuer_key, &[b"A", head_nonce]);

    let mid_start = SIG_NONCE_HEAD_LEN + SIG_ANCHOR_LEN;
    let anchor_b_start = payload.len() - SIG_MAC_LEN - SIG_ANCHOR_LEN;
    let anchor_b = &payload[anchor_b_start..payload.len() - SIG_MAC_LEN];
    let expected_b = hmac_sha256(
        &issuer_key,
        &[b"B", &payload[mid_start..mid_start + SIG_MID_NONCE_LEN]],
    );

    bool::from(anchor_a.ct_eq(&expected_a[..SIG_ANCHOR_LEN]))
        && bool::from(anchor_b.ct_eq(&expected_b[..SIG_ANCHOR_LEN]))
}

fn xor_websearch_keystream(enc_key: &[u8; 32], nonce: &[u8], buf: &mut [u8]) {
    for (block_idx, chunk) in buf.chunks_mut(32).enumerate() {
        let idx_bytes = (block_idx as u32).to_be_bytes();
        let keystream = hmac_sha256(enc_key, &[nonce, &idx_bytes]);
        for (dst, ks) in chunk.iter_mut().zip(keystream.iter()) {
            *dst ^= *ks;
        }
    }
}

/// 将 `web_search` 明文网页摘要加密并编码为与官方 `encrypted_content` 同形态的标准 Base64 密文串。
pub fn encrypt_web_search_snippet(plaintext: &str) -> String {
    let enc_key = derive_subkey(b"kiro-rs:websearch:enc:v1");
    let mac_key = derive_subkey(b"kiro-rs:websearch:mac:v1");

    let mut nonce = [0u8; WS_ENC_NONCE_LEN];
    for b in &mut nonce {
        *b = fastrand::u8(..);
    }

    let raw = plaintext.as_bytes();
    let unpadded_len = 4 + raw.len();
    let frame_len = unpadded_len.max(WS_ENC_MIN_FRAME_LEN);
    let mut frame = Vec::with_capacity(frame_len);
    frame.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    frame.extend_from_slice(raw);
    while frame.len() < frame_len {
        frame.push(fastrand::u8(..));
    }

    xor_websearch_keystream(&enc_key, &nonce, &mut frame);
    let tag = hmac_sha256(&mac_key, &[b"ws-v1", &[WS_ENC_VERSION], &nonce, &frame]);

    let mut out = Vec::with_capacity(1 + WS_ENC_NONCE_LEN + frame.len() + WS_ENC_MAC_LEN);
    out.push(WS_ENC_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&frame);
    out.extend_from_slice(&tag[..WS_ENC_MAC_LEN]);
    STANDARD.encode(out)
}

/// 尝试解密本机签发的 `web_search_result.encrypted_content`；若系外部纯血密文或被篡改则返回 `None`。
pub fn decrypt_web_search_snippet(encoded: &str) -> Option<String> {
    let bytes = STANDARD.decode(encoded.trim()).ok()?;
    let min_total = 1 + WS_ENC_NONCE_LEN + WS_ENC_MIN_FRAME_LEN + WS_ENC_MAC_LEN;
    if bytes.len() < min_total || bytes[0] != WS_ENC_VERSION {
        return None;
    }
    let nonce = &bytes[1..1 + WS_ENC_NONCE_LEN];
    let ct_end = bytes.len() - WS_ENC_MAC_LEN;
    let ciphertext = &bytes[1 + WS_ENC_NONCE_LEN..ct_end];
    let tag = &bytes[ct_end..];

    let enc_key = derive_subkey(b"kiro-rs:websearch:enc:v1");
    let mac_key = derive_subkey(b"kiro-rs:websearch:mac:v1");
    let expected_tag = hmac_sha256(&mac_key, &[b"ws-v1", &[WS_ENC_VERSION], nonce, ciphertext]);
    if !bool::from(tag.ct_eq(&expected_tag[..WS_ENC_MAC_LEN])) {
        return None;
    }

    let mut frame = ciphertext.to_vec();
    xor_websearch_keystream(&enc_key, nonce, &mut frame);
    let len = u32::from_be_bytes(frame.get(..4)?.try_into().ok()?) as usize;
    let plain_bytes = frame.get(4..4usize.checked_add(len)?)?;
    String::from_utf8(plain_bytes.to_vec()).ok()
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
            tool_use_id_from_upstream("toolu_bdrk_01AbCdEfGhIjKlMnOpQrStUv"),
            "toolu_01AbCdEfGhIjKlMnOpQrStUv"
        );
        assert_anthropic_id(&tool_use_id_from_upstream("toolu_bdrk_"), "toolu_01");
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

    #[test]
    fn thinking_signature_detects_head_mid_tail_and_text_tampering() {
        let text = "Step 1: compute 17 * 23 = 391.";
        let sig = thinking_signature_for_text(text);
        assert_eq!(
            verify_thinking_signature(&sig, text),
            ThinkingSignatureStatus::ValidSynthetic
        );
        // 篡改 thinking 原文但保留原 signature
        assert_eq!(
            verify_thinking_signature(&sig, "Step 1: compute 17 * 23 = 392."),
            ThinkingSignatureStatus::TamperedSynthetic
        );

        let raw = STANDARD.decode(&sig).unwrap();
        // 篡改头部 nonce 字节（anchor_b 仍命中 -> TamperedSynthetic）
        let mut head_mut = raw.clone();
        head_mut[4] ^= 0x55;
        assert_eq!(
            verify_thinking_signature(&STANDARD.encode(&head_mut), text),
            ThinkingSignatureStatus::TamperedSynthetic
        );

        // 篡改中部字节（anchor_a 仍命中 -> TamperedSynthetic）
        let mut mid_mut = raw.clone();
        let mid_idx = raw.len() / 2;
        mid_mut[mid_idx] ^= 0xAA;
        assert_eq!(
            verify_thinking_signature(&STANDARD.encode(&mid_mut), text),
            ThinkingSignatureStatus::TamperedSynthetic
        );

        // 篡改尾部 MAC 字节（anchor_a & anchor_b 仍命中 -> TamperedSynthetic）
        let mut tail_mut = raw.clone();
        *tail_mut.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            verify_thinking_signature(&STANDARD.encode(&tail_mut), text),
            ThinkingSignatureStatus::TamperedSynthetic
        );

        // 畸形与截断签名
        assert_eq!(
            verify_thinking_signature("not-base64!!!", text),
            ThinkingSignatureStatus::Malformed
        );
        assert_eq!(
            verify_thinking_signature(&STANDARD.encode(&raw[..raw.len() - 3]), text),
            ThinkingSignatureStatus::Malformed
        );

        // 外部合法 protobuf 外形签名（非本机锚点）
        let foreign_payload = vec![0x42u8; 180];
        let foreign_sig = STANDARD.encode(encode_protobuf_bytes_field2(&foreign_payload));
        assert_eq!(
            verify_thinking_signature(&foreign_sig, text),
            ThinkingSignatureStatus::ForeignProtobuf
        );
    }

    #[test]
    fn upstream_thinking_signature_capsule_roundtrips_and_detects_tampering() {
        let thinking = "Let me carefully analyze the algorithm complexity.";
        let raw_aws_sig = "EqQBCgIYAhIM BedrockNativeSignaturePayload_0123456789+/==";
        let wrapped = wrap_upstream_thinking_signature(raw_aws_sig, thinking);

        // 1. 外观为标准 protobuf field 2 + Base64，且通过本机双锚点 + HMAC 验真
        let decoded = STANDARD.decode(&wrapped).expect("valid base64");
        assert_eq!(decoded[0], 0x12);
        assert_eq!(
            verify_thinking_signature(&wrapped, thinking),
            ThinkingSignatureStatus::ValidSynthetic
        );
        assert!(is_synthetic_thinking_signature(&wrapped));

        // 2. converter 解封可 100% 还原上游原始 Bedrock 签名；纯本机合成签名解封返回 None
        assert_eq!(
            unwrap_upstream_thinking_signature(&wrapped, thinking).as_deref(),
            Some(raw_aws_sig)
        );
        let pure_synth = thinking_signature_for_text(thinking);
        assert_eq!(unwrap_upstream_thinking_signature(&pure_synth, thinking), None);

        // 3. 篡改任意 1 字节签名或思考正文：验签立即判定 TamperedSynthetic（HTTP 400），且拒绝解封
        let mut tampered_bytes = decoded.clone();
        *tampered_bytes.last_mut().unwrap() ^= 0x01;
        let tampered_sig = STANDARD.encode(&tampered_bytes);
        assert_eq!(
            verify_thinking_signature(&tampered_sig, thinking),
            ThinkingSignatureStatus::TamperedSynthetic
        );
        assert_eq!(
            unwrap_upstream_thinking_signature(&tampered_sig, thinking),
            None
        );
        assert_eq!(
            verify_thinking_signature(&wrapped, "Tampered thinking text"),
            ThinkingSignatureStatus::TamperedSynthetic
        );
    }

    #[test]
    fn pure_claude_thinking_signature_capsule_isolates_from_krs2_and_roundtrips() {
        let thinking = "Let me check the user question carefully.";
        let pure_sig = "EqQBCgIYAhIM_PureAnthropicSignature_ABCDEF123456+/==";
        let wrapped = wrap_pure_claude_thinking_signature(pure_sig, thinking);

        assert_eq!(
            verify_thinking_signature(&wrapped, thinking),
            ThinkingSignatureStatus::ValidSynthetic
        );
        assert!(is_synthetic_thinking_signature(&wrapped));
        assert_eq!(unwrap_upstream_thinking_signature(&wrapped, thinking), None);
        assert_eq!(
            unwrap_pure_claude_thinking_signature(&wrapped, thinking).as_deref(),
            Some(pure_sig)
        );
        let krs2 = wrap_upstream_thinking_signature(pure_sig, thinking);
        assert_eq!(unwrap_pure_claude_thinking_signature(&krs2, thinking), None);
        assert_eq!(
            verify_thinking_signature(&wrapped, "tampered"),
            ThinkingSignatureStatus::TamperedSynthetic
        );
    }

    #[test]
    fn web_search_snippet_encryption_roundtrips_and_rejects_tamper() {
        for sample in ["", "Rust 2024 edition release notes & benchmarks — 中文摘要测试"] {
            let enc = encrypt_web_search_snippet(sample);
            assert!(enc.len() > 100, "ciphertext should look like official blob: {enc}");
            assert!(!enc.contains(' '));
            assert_eq!(decrypt_web_search_snippet(&enc).as_deref(), Some(sample));

            let mut raw = STANDARD.decode(&enc).unwrap();
            *raw.last_mut().unwrap() ^= 0x01;
            let tampered = STANDARD.encode(&raw);
            assert!(decrypt_web_search_snippet(&tampered).is_none());
        }
    }
}
