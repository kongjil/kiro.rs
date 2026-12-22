//! AWS Event Stream 流式解码器
//!
//! 使用状态机处理流式数据，支持断点续传和容错处理
//!
//! ## 状态机设计
//!
//! 参考 kiro-kt 项目的状态机设计，采用四态模型：
//!
//! ```text
//! ┌─────────────────┐
//! │      Ready      │  (初始态，就绪接收数据)
//! └────────┬────────┘
//!          │ feed() 提供数据
//!          ↓
//! ┌─────────────────┐
//! │     Parsing     │  decode() 尝试解析
//! └────────┬────────┘
//!          │
//!     ┌────┴────────────┐
//!     ↓                 ↓
//!  [成功]            [失败]
//!     │                 │
//!     ↓                 ├─> error_count++
//! ┌─────────┐           │
//! │  Ready  │           ├─> error_count < max_errors?
//! └─────────┘           │    YES → Recovering → Ready
//!                       │    NO  ↓
//!                  ┌────────────┐
//!                  │   Stopped  │ (终止态)
//!                  └────────────┘
//! ```

use super::error::{ParseError, ParseResult};
use super::frame::{Frame, PRELUDE_SIZE, parse_frame};
use bytes::{Buf, BytesMut};

/// 默认最大缓冲区大小 (16 MB)
pub const DEFAULT_MAX_BUFFER_SIZE: usize = 16 * 1024 * 1024;

/// 默认最大连续错误数
pub const DEFAULT_MAX_ERRORS: usize = 5;

/// 默认初始缓冲区容量
pub const DEFAULT_BUFFER_CAPACITY: usize = 8192;

/// 上游流式响应的线协议格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamWireFormat {
    /// AWS Event Stream 二进制帧（`generateAssistantResponse` / `SendMessageStreaming`）。
    #[default]
    BinaryEventStream,
    /// OpenAI Responses 风格 SSE 文本流（Kiro IDE 新版 `POST /v1/responses`）。
    ResponsesSse,
}

/// 解码器状态
///
/// 采用四态模型，参考 kiro-kt 的设计：
/// - Ready: 就绪状态，可以接收数据
/// - Parsing: 正在解析帧
/// - Recovering: 恢复中（尝试跳过损坏数据）
/// - Stopped: 已停止（错误过多，终止态）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoderState {
    /// 就绪，可以接收数据
    Ready,
    /// 正在解析帧
    Parsing,
    /// 恢复中（跳过损坏数据）
    Recovering,
    /// 已停止（错误过多）
    Stopped,
}

/// 流式事件解码器
///
/// 用于从字节流中解析 AWS Event Stream 消息帧
///
/// # Example
///
/// ```rust,ignore
/// use kiro_rs::kiro::parser::EventStreamDecoder;
///
/// let mut decoder = EventStreamDecoder::new();
///
/// // 提供流数据
/// decoder.feed(chunk)?;
///
/// // 解码所有可用帧
/// for result in decoder.decode_iter() {
///     match result {
///         Ok(frame) => println!("Got frame: {:?}", frame.event_type()),
///         Err(e) => eprintln!("Parse error: {}", e),
///     }
/// }
/// ```
pub struct EventStreamDecoder {
    /// 内部缓冲区（BinaryEventStream 模式使用）
    buffer: BytesMut,
    /// CreateResponse SSE 适配器（ResponsesSse 模式使用）
    sse_adapter: Option<crate::kiro::responses_api::ResponsesSseAdapter>,
    cost_meter: Option<crate::admin::costs::CallMeter>,
    /// 当前状态
    state: DecoderState,
    /// 已处理的帧数量
    frames_decoded: usize,
    /// 连续错误计数
    error_count: usize,
    /// 最大连续错误数
    max_errors: usize,
    /// 最大缓冲区大小
    max_buffer_size: usize,
    /// 跳过的字节数（用于调试）
    bytes_skipped: usize,
}

impl Default for EventStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl EventStreamDecoder {
    pub(crate) fn with_cost_meter(mut self, meter: Option<crate::admin::costs::CallMeter>) -> Self {
        self.cost_meter = meter;
        self
    }

    /// 配置流式响应线协议（默认 `BinaryEventStream`；`POST /v1/responses` 使用 `ResponsesSse`）。
    pub fn with_wire_format(mut self, format: StreamWireFormat) -> Self {
        self.sse_adapter = match format {
            StreamWireFormat::BinaryEventStream => None,
            StreamWireFormat::ResponsesSse => {
                Some(crate::kiro::responses_api::ResponsesSseAdapter::new())
            }
        };
        self
    }

    pub(crate) async fn finish_cost(&mut self, complete: bool) {
        if let Some(meter) = self.cost_meter.take() {
            let status = if complete && !self.has_pending_data() { "complete" } else { "partial" };
            meter.finish(status).await;
        }
    }

    /// EOF with pending bytes means an event frame was truncated.
    pub fn has_pending_data(&self) -> bool {
        if let Some(adapter) = &self.sse_adapter {
            adapter.has_pending_data()
        } else {
            !self.buffer.is_empty()
        }
    }

    /// 创建新的解码器
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_BUFFER_CAPACITY)
    }

    /// 创建具有指定缓冲区大小的解码器
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buffer: BytesMut::with_capacity(capacity),
            sse_adapter: None,
            cost_meter: None,
            state: DecoderState::Ready,
            frames_decoded: 0,
            error_count: 0,
            max_errors: DEFAULT_MAX_ERRORS,
            max_buffer_size: DEFAULT_MAX_BUFFER_SIZE,
            bytes_skipped: 0,
        }
    }

    /// 向解码器提供数据
    ///
    /// # Returns
    /// - `Ok(())` - 数据已添加到缓冲区
    /// - `Err(BufferOverflow)` - 缓冲区已满
    pub fn feed(&mut self, data: &[u8]) -> ParseResult<()> {
        if let Some(adapter) = &mut self.sse_adapter {
            let res = adapter.feed(data);
            if res.is_err() {
                if let Some(meter) = &mut self.cost_meter {
                    meter.mark_incomplete();
                }
            }
            if self.state == DecoderState::Recovering {
                self.state = DecoderState::Ready;
            }
            return res;
        }

        // 检查缓冲区大小限制
        let new_size = self.buffer.len() + data.len();
        if new_size > self.max_buffer_size {
            return Err(ParseError::BufferOverflow {
                size: new_size,
                max: self.max_buffer_size,
            });
        }

        self.buffer.extend_from_slice(data);

        // 从 Recovering 状态恢复到 Ready
        if self.state == DecoderState::Recovering {
            self.state = DecoderState::Ready;
        }

        Ok(())
    }

    /// 尝试解码下一个帧
    ///
    /// # Returns
    /// - `Ok(Some(frame))` - 成功解码一个帧
    /// - `Ok(None)` - 数据不足，需要更多数据
    /// - `Err(e)` - 解码错误
    pub fn decode(&mut self) -> ParseResult<Option<Frame>> {
        // 如果已停止，直接返回错误
        if self.state == DecoderState::Stopped {
            return Err(ParseError::TooManyErrors {
                count: self.error_count,
                last_error: "解码器已停止".to_string(),
            });
        }

        if let Some(adapter) = &mut self.sse_adapter {
            return match adapter.pop_frame() {
                Some(frame) => {
                    self.state = DecoderState::Ready;
                    self.frames_decoded += 1;
                    self.error_count = 0;
                    if let Some(meter) = &mut self.cost_meter {
                        meter.observe(&frame);
                    }
                    Ok(Some(frame))
                }
                None => {
                    self.state = DecoderState::Ready;
                    Ok(None)
                }
            };
        }

        // 缓冲区为空，保持 Ready 状态
        if self.buffer.is_empty() {
            self.state = DecoderState::Ready;
            return Ok(None);
        }

        // 转移到 Parsing 状态
        self.state = DecoderState::Parsing;

        match parse_frame(&self.buffer) {
            Ok(Some((frame, consumed))) => {
                // 成功解析
                self.buffer.advance(consumed);
                self.state = DecoderState::Ready;
                self.frames_decoded += 1;
                self.error_count = 0; // 重置连续错误计数
                if let Some(meter) = &mut self.cost_meter {
                    meter.observe(&frame);
                }
                Ok(Some(frame))
            }
            Ok(None) => {
                // 数据不足，回到 Ready 状态等待更多数据
                self.state = DecoderState::Ready;
                Ok(None)
            }
            Err(e) => {
                if let Some(meter) = &mut self.cost_meter {
                    meter.mark_incomplete();
                }
                self.error_count += 1;
                let error_msg = e.to_string();

                // 检查是否超过最大错误数
                if self.error_count >= self.max_errors {
                    self.state = DecoderState::Stopped;
                    tracing::error!(
                        "解码器停止: 连续 {} 次错误，最后错误: {}",
                        self.error_count,
                        error_msg
                    );
                    return Err(ParseError::TooManyErrors {
                        count: self.error_count,
                        last_error: error_msg,
                    });
                }

                // 根据错误类型采用不同的恢复策略；成功推进缓冲区后回到 Ready 状态，
                // 使 decode_iter() 能在后续迭代继续消费当前缓冲区内剩余的合法帧。
                if self.try_recover(&e) {
                    self.state = DecoderState::Ready;
                } else {
                    self.state = DecoderState::Recovering;
                }
                Err(e)
            }
        }
    }

    /// 创建解码迭代器
    pub fn decode_iter(&mut self) -> DecodeIter<'_> {
        DecodeIter { decoder: self }
    }

    /// 尝试容错恢复
    ///
    /// 根据错误类型采用不同的恢复策略（参考 kiro-kt 的设计）：
    /// - Prelude 阶段错误（CRC 失败、长度异常）：跳过 1 字节，尝试找下一帧边界
    /// - Data 阶段错误（Message CRC 失败、Header 解析失败）：跳过整个损坏帧
    ///
    /// 返回是否成功推进了内部缓冲区。
    fn try_recover(&mut self, error: &ParseError) -> bool {
        if self.buffer.is_empty() {
            return false;
        }

        match error {
            // Prelude 阶段错误：可能是帧边界错位，逐字节扫描找下一个有效边界
            ParseError::PreludeCrcMismatch { .. }
            | ParseError::MessageTooSmall { .. }
            | ParseError::MessageTooLarge { .. } => {
                let skipped_byte = self.buffer[0];
                self.buffer.advance(1);
                self.bytes_skipped += 1;
                tracing::warn!(
                    "Prelude 错误恢复: 跳过字节 0x{:02x} (累计跳过 {} 字节)",
                    skipped_byte,
                    self.bytes_skipped
                );
                true
            }

            // Data 阶段错误：帧边界正确但数据损坏，跳过整个帧
            ParseError::MessageCrcMismatch { .. } | ParseError::HeaderParseFailed(_) => {
                // 尝试读取 total_length 来跳过整帧
                if self.buffer.len() >= PRELUDE_SIZE {
                    let total_length = u32::from_be_bytes([
                        self.buffer[0],
                        self.buffer[1],
                        self.buffer[2],
                        self.buffer[3],
                    ]) as usize;

                    // 确保 total_length 合理且缓冲区有足够数据
                    if total_length >= 16 && total_length <= self.buffer.len() {
                        tracing::warn!("Data 错误恢复: 跳过损坏帧 ({} 字节)", total_length);
                        self.buffer.advance(total_length);
                        self.bytes_skipped += total_length;
                        return true;
                    }
                }

                // 无法确定帧长度，回退到逐字节跳过
                let skipped_byte = self.buffer[0];
                self.buffer.advance(1);
                self.bytes_skipped += 1;
                tracing::warn!(
                    "Data 错误恢复 (回退): 跳过字节 0x{:02x} (累计跳过 {} 字节)",
                    skipped_byte,
                    self.bytes_skipped
                );
                true
            }

            // 其他错误：逐字节跳过
            _ => {
                let skipped_byte = self.buffer[0];
                self.buffer.advance(1);
                self.bytes_skipped += 1;
                tracing::warn!(
                    "通用错误恢复: 跳过字节 0x{:02x} (累计跳过 {} 字节)",
                    skipped_byte,
                    self.bytes_skipped
                );
                true
            }
        }
    }

}

/// 解码迭代器
pub struct DecodeIter<'a> {
    decoder: &'a mut EventStreamDecoder,
}

impl<'a> Iterator for DecodeIter<'a> {
    type Item = ParseResult<Frame>;

    fn next(&mut self) -> Option<Self::Item> {
        // 如果处于 Stopped 或 Recovering 状态，停止迭代
        match self.decoder.state {
            DecoderState::Stopped => return None,
            DecoderState::Recovering => return None,
            _ => {}
        }

        match self.decoder.decode() {
            Ok(Some(frame)) => Some(Ok(frame)),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decoder_feed() {
        let mut decoder = EventStreamDecoder::new();
        assert!(decoder.feed(&[1, 2, 3, 4]).is_ok());
    }

    #[test]
    fn test_decoder_insufficient_data() {
        let mut decoder = EventStreamDecoder::new();
        decoder.feed(&[0u8; 10]).unwrap();

        let result = decoder.decode();
        assert!(matches!(result, Ok(None)));
    }

    fn build_raw_frame(payload: &[u8]) -> Vec<u8> {
        use super::super::crc::crc32;

        let total_length = (PRELUDE_SIZE + payload.len() + 4) as u32;
        let mut frame = Vec::with_capacity(total_length as usize);
        frame.extend_from_slice(&total_length.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes()); // header_length = 0
        let prelude_crc = crc32(&frame[0..8]);
        frame.extend_from_slice(&prelude_crc.to_be_bytes());
        frame.extend_from_slice(payload);
        let msg_crc = crc32(&frame);
        frame.extend_from_slice(&msg_crc.to_be_bytes());
        frame
    }

    #[test]
    fn test_decode_iter_continues_decoding_buffered_frames_after_recovery() {
        let mut chunk = vec![0x00]; // 1 个错位垃圾字节（使前 4 字节看起来像一个大 total_length）
        chunk.extend_from_slice(&build_raw_frame(br#"{"seq":1}"#));
        chunk.extend_from_slice(&build_raw_frame(br#"{"seq":2}"#));

        let mut decoder = EventStreamDecoder::new();
        decoder.feed(&chunk).unwrap();

        let results: Vec<_> = decoder.decode_iter().collect();
        assert_eq!(results.len(), 3, "expected 1 error followed by 2 frames");
        assert!(results[0].is_err());
        assert_eq!(results[1].as_ref().unwrap().payload, br#"{"seq":1}"#);
        assert_eq!(results[2].as_ref().unwrap().payload, br#"{"seq":2}"#);
        assert!(!decoder.has_pending_data());
        assert_eq!(decoder.state, DecoderState::Ready);
    }

    #[test]
    fn test_decoder_responses_sse_wire_format_emits_standard_frames() {
        let mut decoder = EventStreamDecoder::new().with_wire_format(StreamWireFormat::ResponsesSse);
        decoder
            .feed(
                concat!(
                    "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"m1\",\"content_index\":0,\"delta\":\"ok\"}\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"kiro:credits\":{\"value\":0.05}}}}\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        let frames: Vec<Frame> = decoder.decode_iter().map(Result::unwrap).collect();
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].event_type(), Some("assistantResponseEvent"));
        assert_eq!(frames[1].event_type(), Some("metadataEvent"));
        assert_eq!(frames[2].event_type(), Some("meteringEvent"));
        assert!(!decoder.has_pending_data());
    }
}
