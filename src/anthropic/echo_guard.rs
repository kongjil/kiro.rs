//! 回复开头 `<system-reminder>` 回声过滤守卫
//!
//! 移植自 `TsinHzl/kiro2cc-proxy` 的 `ResponseEchoGuard`：
//! 上游模型偶尔会在回复最开头原样复述上下文中的 `<system-reminder>...</system-reminder>`
//! 块。本守卫仅作用于回复开头的首个非空白片段：
//! - 首个非空白字符不是 `<` 或偏离 `<system-reminder>` 前缀时立即进入直通模式（零延迟）；
//! - 完整匹配开头的一个或多个 `<system-reminder>...</system-reminder>` 块时静默剥离，
//!   同时剥离其后紧跟的空白换行；
//! - 缓冲区超过 4 KB 上限或流结束仍未闭合时，原样吐出暂存文本（永不吞字或死等）；
//! - 回复正文中间出现的 `<system-reminder>` 提及一律不受影响。

use std::borrow::Cow;

const OPEN_TAG: &str = "<system-reminder>";
const CLOSE_TAG: &str = "</system-reminder>";
const MAX_BUFFER_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardState {
    /// 正在检查回复开头是否出现 `<system-reminder>` 回声
    Checking,
    /// 已确认开头无回声或已完成前导回声剥离，后续全量零延迟直通
    Passthrough,
}

/// 流式回复开头 `<system-reminder>` 回声剥离器
#[derive(Debug)]
pub(crate) struct ResponseEchoGuard {
    state: GuardState,
    buf: String,
    stripped_any: bool,
}

impl Default for ResponseEchoGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponseEchoGuard {
    pub(crate) fn new() -> Self {
        Self {
            state: GuardState::Checking,
            buf: String::new(),
            stripped_any: false,
        }
    }

    /// 喂入一段流式正文，返回当前可安全下发给客户端的文本。
    pub(crate) fn filter(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        if self.state == GuardState::Passthrough {
            return chunk.to_string();
        }

        self.buf.push_str(chunk);
        self.try_resolve()
    }

    /// 流结束或进入工具块前冲刷残余缓冲；未闭合标签按原文放出，避免丢字。
    pub(crate) fn flush(&mut self) -> String {
        self.state = GuardState::Passthrough;
        if self.buf.is_empty() {
            return String::new();
        }
        let rest = std::mem::take(&mut self.buf);
        if self.stripped_any {
            rest.trim_start().to_string()
        } else {
            rest
        }
    }

    fn try_resolve(&mut self) -> String {
        loop {
            let trimmed_start_len = self.buf.len() - self.buf.trim_start().len();
            let rest = &self.buf[trimmed_start_len..];

            if rest.is_empty() {
                if self.buf.len() > MAX_BUFFER_BYTES {
                    return self.release_passthrough();
                }
                return String::new();
            }

            if rest.starts_with(OPEN_TAG) {
                let after_open = &rest[OPEN_TAG.len()..];
                if let Some(close_rel) = after_open.find(CLOSE_TAG) {
                    let end_offset =
                        trimmed_start_len + OPEN_TAG.len() + close_rel + CLOSE_TAG.len();
                    self.buf.drain(..end_offset);
                    self.stripped_any = true;
                    tracing::debug!("已剥离模型回复开头回声的 <system-reminder> 块");
                    continue;
                }
                if self.buf.len() > MAX_BUFFER_BYTES {
                    return self.release_passthrough();
                }
                return String::new();
            }

            if OPEN_TAG.starts_with(rest) {
                if self.buf.len() > MAX_BUFFER_BYTES {
                    return self.release_passthrough();
                }
                return String::new();
            }

            return self.release_passthrough();
        }
    }

    fn release_passthrough(&mut self) -> String {
        self.state = GuardState::Passthrough;
        let out = std::mem::take(&mut self.buf);
        if self.stripped_any {
            out.trim_start().to_string()
        } else {
            out
        }
    }
}

/// 非流式辅助：剥离文本开头的一个或多个 `<system-reminder>...</system-reminder>` 回声块。
pub(crate) fn strip_leading_system_reminders(text: &str) -> Cow<'_, str> {
    if !text.trim_start().starts_with(OPEN_TAG) {
        return Cow::Borrowed(text);
    }
    let mut guard = ResponseEchoGuard::new();
    let mut out = guard.filter(text);
    out.push_str(&guard.flush());
    if out == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_text_passes_through_immediately() {
        let mut g = ResponseEchoGuard::new();
        assert_eq!(g.filter("Hello world"), "Hello world");
        assert_eq!(g.filter("<system-reminder>mid</system-reminder>"), "<system-reminder>mid</system-reminder>");
        assert_eq!(g.flush(), "");
    }

    #[test]
    fn strips_single_and_multiple_leading_reminders_across_chunks() {
        let mut g = ResponseEchoGuard::new();
        assert_eq!(g.filter("  <sys"), "");
        assert_eq!(g.filter("tem-reminder>echo 1</system-"), "");
        assert_eq!(g.filter("reminder>\n\n<system-reminder>echo 2</system-reminder>\nReal answer"), "Real answer");
        assert_eq!(g.flush(), "");
    }

    #[test]
    fn unclosed_reminder_flushes_verbatim_at_eof() {
        let mut g = ResponseEchoGuard::new();
        assert_eq!(g.filter("<system-reminder>never closed"), "");
        assert_eq!(g.flush(), "<system-reminder>never closed");
    }

    #[test]
    fn overflow_releases_buffer_and_enters_passthrough() {
        let mut g = ResponseEchoGuard::new();
        let big = format!("<system-reminder>{}", "a".repeat(MAX_BUFFER_BYTES + 10));
        assert_eq!(g.filter(&big), big);
        assert_eq!(g.filter("tail"), "tail");
    }

    #[test]
    fn non_streaming_helper_strips_leading_only() {
        let raw = "<system-reminder>secret</system-reminder>\n\nHere is <system-reminder>doc</system-reminder>.";
        assert_eq!(
            strip_leading_system_reminders(raw),
            "Here is <system-reminder>doc</system-reminder>."
        );
        assert_eq!(strip_leading_system_reminders("Normal"), "Normal");
    }
}
