//! Admin API 按 IP 认证失败防爆破限流器
//!
//! 移植并适配自 `TsinHzl/kiro2cc-proxy` 的 `AdminAuthThrottle`：
//! - 同一来源 IP 在 10 分钟滑动窗口内携带错误密钥连续失败达到 5 次，锁定 10 分钟（返回 HTTP 429 + `Retry-After`）；
//! - 未携带凭证的请求不计入失败次数（避免浏览器首次打开登录页触发误锁）；
//! - 校验与计数在单次互斥锁内原子完成，避免并发绕过或锁状态竞态；
//! - 追踪表上限 4096 条，满额时自动清理过期条目并淘汰最旧条目，防止内存无界增长；
//! - 支持从 `ConnectInfo<SocketAddr>` 读取真实对端 IP，并仅在对端为本机回环（本地 nginx 反代场景）时
//!   信任 `X-Real-IP` / `X-Forwarded-For` 中的客户端 IP，防止外网直连伪造头绕过。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use axum::extract::ConnectInfo;
use axum::http::Request;
use parking_lot::Mutex;

const MAX_ATTEMPTS: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(10 * 60);
const LOCK_DURATION: Duration = Duration::from_secs(10 * 60);
const MAX_TRACKED_IPS: usize = 4096;

#[derive(Debug, Clone)]
struct FailureRecord {
    count: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

/// 认证校验结果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthThrottleVerdict {
    /// 密钥正确（已清空该 IP 的失败计数）
    Allowed,
    /// 密钥错误或未提供（返回 401）
    Unauthorized,
    /// 该 IP 处于防爆破锁定期（返回 429，携带剩余锁定秒数）
    Locked { retry_after_secs: u64 },
}

/// Admin API 按来源 IP 防爆破状态器
#[derive(Debug, Default)]
pub struct AdminAuthThrottle {
    records: Mutex<HashMap<IpAddr, FailureRecord>>,
}

impl AdminAuthThrottle {
    pub fn new() -> Self {
        Self::default()
    }

    /// 原子执行锁定检查、凭证校验与失败计数更新。
    ///
    /// - `provided_key == None`：若 IP 已被锁定仍返回 `Locked`，否则返回 `Unauthorized` 且**不计入**失败次数；
    /// - `provided_key == Some(k)`：若已锁定返回 `Locked`；若 `verify(k)` 成功则清除记录并返回 `Allowed`；
    ///   否则累加失败计数，达阈值即锁定并返回 `Locked`。
    pub fn verify_and_record<F>(
        &self,
        ip: IpAddr,
        provided_key: Option<&str>,
        verify: F,
    ) -> AuthThrottleVerdict
    where
        F: FnOnce(&str) -> bool,
    {
        self.verify_and_record_at(ip, provided_key, verify, Instant::now())
    }

    fn verify_and_record_at<F>(
        &self,
        ip: IpAddr,
        provided_key: Option<&str>,
        verify: F,
        now: Instant,
    ) -> AuthThrottleVerdict
    where
        F: FnOnce(&str) -> bool,
    {
        let ip = canonicalize_ip(ip);
        let mut map = self.records.lock();

        if let Some(rec) = map.get(&ip)
            && let Some(until) = rec.locked_until
        {
            if now < until {
                let remaining = until.saturating_duration_since(now).as_secs().max(1);
                return AuthThrottleVerdict::Locked {
                    retry_after_secs: remaining,
                };
            }
            // 锁定已自然到期，先清除旧记录
            map.remove(&ip);
        }

        let Some(key) = provided_key else {
            return AuthThrottleVerdict::Unauthorized;
        };

        if verify(key) {
            map.remove(&ip);
            return AuthThrottleVerdict::Allowed;
        }

        // 记录错误凭证尝试
        if !map.contains_key(&ip) && map.len() >= MAX_TRACKED_IPS {
            Self::prune_locked(&mut map, now);
        }

        let rec = map.entry(ip).or_insert_with(|| FailureRecord {
            count: 0,
            window_start: now,
            locked_until: None,
        });

        if now.saturating_duration_since(rec.window_start) >= FAILURE_WINDOW {
            rec.count = 0;
            rec.window_start = now;
            rec.locked_until = None;
        }

        rec.count = rec.count.saturating_add(1);
        if rec.count >= MAX_ATTEMPTS {
            rec.locked_until = Some(now + LOCK_DURATION);
            tracing::warn!(
                client_ip = %ip,
                attempts = rec.count,
                lock_secs = LOCK_DURATION.as_secs(),
                "Admin API 连续认证失败达到阈值，已临时锁定该来源 IP"
            );
            return AuthThrottleVerdict::Locked {
                retry_after_secs: LOCK_DURATION.as_secs(),
            };
        }

        AuthThrottleVerdict::Unauthorized
    }

    fn prune_locked(map: &mut HashMap<IpAddr, FailureRecord>, now: Instant) {
        map.retain(|_, rec| {
            let locked = rec.locked_until.is_some_and(|until| now < until);
            let active_window = now.saturating_duration_since(rec.window_start) < FAILURE_WINDOW;
            locked || active_window
        });
        while map.len() >= MAX_TRACKED_IPS {
            // 优先淘汰未处于活跃锁定状态的旧条目，避免攻击者泛洪新 IP 冲掉已被封禁的条目。
            let oldest_unlocked = map
                .iter()
                .filter(|(_, rec)| !rec.locked_until.is_some_and(|until| now < until))
                .min_by_key(|(_, rec)| rec.window_start)
                .map(|(&ip, _)| ip);
            let victim = oldest_unlocked.or_else(|| {
                map.iter()
                    .min_by_key(|(_, rec)| rec.window_start)
                    .map(|(&ip, _)| ip)
            });
            if let Some(oldest_ip) = victim {
                map.remove(&oldest_ip);
            } else {
                break;
            }
        }
    }
}

/// 将 IPv4-mapped IPv6 地址（`::ffff:a.b.c.d`）规整为标准 IPv4，确保回环判定与限流桶一致。
fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

/// 从请求中提取用于防爆破计数的客户端 IP。
///
/// 仅当 TCP 对端本身是回环地址（如本机 nginx / 反向代理转发）时，才采信 `X-Real-IP`
/// 或 `X-Forwarded-For` 中的最右非回环合法 IP；外网直连一律以内核 `ConnectInfo<SocketAddr>` 为准，
/// 杜绝攻击者伪造请求头绕过限流。
pub fn extract_client_ip<B>(request: &Request<B>) -> IpAddr {
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| canonicalize_ip(ci.0.ip()));

    if let Some(ip) = peer_ip {
        if ip.is_loopback() {
            if let Some(forwarded) = forwarded_client_ip(request) {
                return forwarded;
            }
        }
        return ip;
    }

    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
}

fn forwarded_client_ip<B>(request: &Request<B>) -> Option<IpAddr> {
    if let Some(raw) = request
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        // 优先检查 X-Forwarded-For 并从右向左扫描，取最右侧非回环 IP（即直接连到本机可信反代的真实对端），
        // 防止反代仅追加 X-Forwarded-For 而未覆写客户端伪造的 X-Real-IP 时被绕过按 IP 限流锁定。
        let mut rightmost_valid = None;
        for part in raw.rsplit(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                let ip = canonicalize_ip(ip);
                if !ip.is_loopback() {
                    return Some(ip);
                }
                if rightmost_valid.is_none() {
                    rightmost_valid = Some(ip);
                }
            }
        }
        if rightmost_valid.is_some() {
            return rightmost_valid;
        }
    }
    if let Some(raw) = request
        .headers()
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
    {
        if let Ok(ip) = raw.trim().parse::<IpAddr>() {
            return Some(canonicalize_ip(ip));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    #[test]
    fn locks_after_five_wrong_attempts_and_recovers_after_window() {
        let throttle = AdminAuthThrottle::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let t0 = Instant::now();

        // 缺少密钥不计入失败次数
        for _ in 0..10 {
            assert_eq!(
                throttle.verify_and_record_at(ip, None, |_| false, t0),
                AuthThrottleVerdict::Unauthorized
            );
        }

        // 前 4 次错误密钥返回 401
        for _ in 0..4 {
            assert_eq!(
                throttle.verify_and_record_at(ip, Some("wrong"), |k| k == "secret", t0),
                AuthThrottleVerdict::Unauthorized
            );
        }

        // 第 5 次触发锁定
        assert_eq!(
            throttle.verify_and_record_at(ip, Some("wrong"), |k| k == "secret", t0),
            AuthThrottleVerdict::Locked {
                retry_after_secs: LOCK_DURATION.as_secs()
            }
        );

        // 锁定期内即使提供正确密钥也拒绝
        assert!(matches!(
            throttle.verify_and_record_at(
                ip,
                Some("secret"),
                |k| k == "secret",
                t0 + Duration::from_secs(60)
            ),
            AuthThrottleVerdict::Locked { .. }
        ));

        // 锁定期满后自动解锁，正确密钥放行
        assert_eq!(
            throttle.verify_and_record_at(
                ip,
                Some("secret"),
                |k| k == "secret",
                t0 + LOCK_DURATION + Duration::from_secs(1)
            ),
            AuthThrottleVerdict::Allowed
        );
    }

    #[test]
    fn successful_login_clears_failure_counter_and_isolates_other_ips() {
        let throttle = AdminAuthThrottle::new();
        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let t0 = Instant::now();

        for _ in 0..4 {
            assert_eq!(
                throttle.verify_and_record_at(ip_a, Some("bad"), |k| k == "ok", t0),
                AuthThrottleVerdict::Unauthorized
            );
        }
        // ip_b 不受 ip_a 影响
        assert_eq!(
            throttle.verify_and_record_at(ip_b, Some("ok"), |k| k == "ok", t0),
            AuthThrottleVerdict::Allowed
        );
        // ip_a 第 5 次传正确密钥则成功并清零计数
        assert_eq!(
            throttle.verify_and_record_at(ip_a, Some("ok"), |k| k == "ok", t0),
            AuthThrottleVerdict::Allowed
        );
        // 再错 1 次不会立刻锁
        assert_eq!(
            throttle.verify_and_record_at(ip_a, Some("bad"), |k| k == "ok", t0),
            AuthThrottleVerdict::Unauthorized
        );
    }

    #[test]
    fn extract_client_ip_only_trusts_forwarded_headers_from_loopback() {
        let mut req_local = Request::builder()
            .header("x-real-ip", "203.0.113.42")
            .body(Body::empty())
            .unwrap();
        req_local
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
        assert_eq!(
            extract_client_ip(&req_local),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))
        );

        let mut req_direct = Request::builder()
            .header("x-real-ip", "203.0.113.99")
            .header("x-forwarded-for", "198.51.100.77")
            .body(Body::empty())
            .unwrap();
        req_direct
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 5], 12345))));
        assert_eq!(
            extract_client_ip(&req_direct),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))
        );
    }

    #[test]
    fn xff_uses_rightmost_non_loopback_and_canonicalizes_ipv4_mapped_v6() {
        let mut req_xff = Request::builder()
            .header("x-forwarded-for", "1.2.3.4, 203.0.113.88, 127.0.0.1")
            .body(Body::empty())
            .unwrap();
        // ::ffff:127.0.0.1 应被识别为回环反代
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        req_xff
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(mapped_loopback, 44321)));
        assert_eq!(
            extract_client_ip(&req_xff),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))
        );

        // ::ffff:203.0.113.88 与 203.0.113.88 应共享同一限流桶
        let throttle = AdminAuthThrottle::new();
        let t0 = Instant::now();
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
        let v6_mapped: IpAddr = "::ffff:203.0.113.88".parse().unwrap();
        for _ in 0..4 {
            assert_eq!(
                throttle.verify_and_record_at(v4, Some("bad"), |_| false, t0),
                AuthThrottleVerdict::Unauthorized
            );
        }
        assert!(matches!(
            throttle.verify_and_record_at(v6_mapped, Some("bad"), |_| false, t0),
            AuthThrottleVerdict::Locked { .. }
        ));
    }

    #[test]
    fn prune_evicts_unlocked_entries_before_active_locks() {
        let throttle = AdminAuthThrottle::new();
        let t0 = Instant::now();
        let locked_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        for _ in 0..MAX_ATTEMPTS {
            throttle.verify_and_record_at(locked_ip, Some("bad"), |_| false, t0);
        }
        // 写入 MAX_TRACKED_IPS 个后续未锁定的单次失败 IP，触发淘汰
        for i in 0..MAX_TRACKED_IPS {
            let ip = IpAddr::V4(Ipv4Addr::new(
                10,
                1,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            throttle.verify_and_record_at(
                ip,
                Some("bad"),
                |_| false,
                t0 + Duration::from_secs(1),
            );
        }
        // 已锁定的 IP 不得被未锁定泛洪条目冲掉
        assert!(matches!(
            throttle.verify_and_record_at(
                locked_ip,
                Some("secret"),
                |k| k == "secret",
                t0 + Duration::from_secs(2)
            ),
            AuthThrottleVerdict::Locked { .. }
        ));
    }

    #[test]
    fn xff_takes_precedence_over_spoofed_x_real_ip() {
        let mut req = Request::builder()
            .header("x-real-ip", "1.2.3.4")
            .header("x-forwarded-for", "1.2.3.4, 203.0.113.77, 127.0.0.1")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
        assert_eq!(
            extract_client_ip(&req),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))
        );
    }
}
