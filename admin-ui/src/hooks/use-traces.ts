import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { getTraces, getFailureStats } from '@/api/traces'
import type { TraceQuery } from '@/types/api'

/**
 * 请求链路查询 hook
 *
 * 切换筛选时保留旧数据避免闪烁。自动刷新由页面上的 AutoRefreshControl 统一管理，
 * 这样用户可以关闭或调整间隔，导航栏的全局刷新也能复用同一份 Query 缓存。
 * `enabled=false` 时不发请求（用于弹框未打开时的懒加载）。
 */
export function useTraces(
  query: TraceQuery,
  enabled = true,
  relativeRangeMinutes?: number | null,
) {
  return useQuery({
    queryKey: ['traces', query, relativeRangeMinutes ?? null],
    queryFn: () => {
      const effectiveQuery: TraceQuery =
        relativeRangeMinutes != null && relativeRangeMinutes > 0 && query.startTime == null
          ? {
              ...query,
              startTime: Math.floor((Date.now() - relativeRangeMinutes * 60_000) / 1000),
            }
          : query
      return getTraces(effectiveQuery)
    },
    enabled,
    staleTime: 10_000,
    refetchInterval: enabled && relativeRangeMinutes !== undefined ? 30_000 : false,
    refetchIntervalInBackground: false,
    placeholderData: keepPreviousData,
    refetchOnWindowFocus: false,
  })
}

/** 按凭据的失败分类计数（鉴权/风控/其他），用于卡片分色展示 */
export function useFailureStats() {
  return useQuery({
    queryKey: ['traces', 'failure-stats'],
    queryFn: getFailureStats,
    refetchInterval: 30_000,
    staleTime: 10_000,
    refetchOnWindowFocus: false,
  })
}
