import { useEffect, useMemo, useState } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Radar,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  AlertTriangle,
  HelpCircle,
  Check,
  Boxes,
  Zap,
  ArrowRight,
  ExternalLink,
} from "lucide-react";
import {
  probeSuspendedCredentials,
  type ProbeSuspendedResult,
  type SuspensionProbeStatus,
} from "@/api/credentials";
import { navigateToBanSettings } from "@/components/audit-suspended-dialog";
import type { CredentialStatusItem } from "@/types/api";
import { extractErrorMessage, cn } from "@/lib/utils";
import { toast } from "sonner";

export interface ProbeSuspendedDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  targetIds?: number[];
  stateCounts: {
    total: number;
    healthy: number;
    throttled: number;
    dead: number;
    suspended: number;
  };
  credentials?: CredentialStatusItem[];
  onSuccess?: (result: ProbeSuspendedResult) => void;
  onViewSuspended?: () => void;
}

type ProbeScope = "enabled" | "all" | "selected";
type ResultFilter = "all" | "suspended" | "issues";

function statusMeta(status: SuspensionProbeStatus) {
  switch (status) {
    case "healthy":
      return {
        label: "健康",
        badgeClass:
          "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
      };
    case "suspended":
      return {
        label: "已封禁",
        badgeClass:
          "border-rose-500/35 bg-rose-500/15 text-rose-700 dark:text-rose-400 font-semibold",
      };
    case "auth_failed":
      return {
        label: "认证失败",
        badgeClass:
          "border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400",
      };
    case "inconclusive":
      return {
        label: "不确定",
        badgeClass:
          "border-border bg-muted text-muted-foreground",
      };
  }
}

export function ProbeSuspendedDialog({
  open,
  onOpenChange,
  targetIds,
  stateCounts,
  credentials = [],
  onSuccess,
  onViewSuspended,
}: ProbeSuspendedDialogProps) {
  const isTargeted = Boolean(targetIds && targetIds.length > 0);
  const enabledCount = Math.max(0, stateCounts.healthy + stateCounts.throttled);

  const [scope, setScope] = useState<ProbeScope>(
    isTargeted ? "selected" : "enabled",
  );
  const [dryRun, setDryRun] = useState(false);
  const [probing, setProbing] = useState(false);
  const [result, setResult] = useState<ProbeSuspendedResult | null>(null);
  const [resultFilter, setResultFilter] = useState<ResultFilter>("all");
  const [ranAsDryRun, setRanAsDryRun] = useState(false);

  // 每次打开弹窗时重置历史结果并根据最新 targetIds 同步默认范围
  useEffect(() => {
    if (open) {
      setScope(isTargeted ? "selected" : "enabled");
      setResult(null);
      setResultFilter("all");
      setRanAsDryRun(false);
    }
  }, [open, isTargeted]);

  const findLabel = (id: number) => {
    const found = credentials.find((c) => c.id === id);
    return found?.email || found?.sourceChannel || `凭据 #${id}`;
  };

  const handleStartProbe = async () => {
    setProbing(true);
    setResult(null);
    setResultFilter("all");
    const currentDryRun = dryRun;
    setRanAsDryRun(currentDryRun);
    try {
      const res = await probeSuspendedCredentials({
        credentialIds: scope === "selected" ? targetIds : undefined,
        includeDisabled: scope === "all" || scope === "selected",
        dryRun: currentDryRun,
      });
      setResult(res);
      onSuccess?.(res);

      if (res.probedCount === 0) {
        toast.info("当前范围内没有可探测的凭据");
      } else if (res.suspendedCount > 0) {
        if (currentDryRun) {
          toast.warning(
            `演练完成：探测 ${res.probedCount} 个，检出 ${res.suspendedCount} 个封禁账号（未写入禁用状态）`,
          );
        } else if (res.newlyDisabledCount > 0) {
          toast.success(
            `探测完成：共 ${res.probedCount} 个，健康 ${res.healthyCount} 个，新隔离 ${res.newlyDisabledCount} 个封禁账号`,
          );
        } else {
          toast.info(
            `探测完成：共 ${res.probedCount} 个，检出 ${res.suspendedCount} 个封禁账号（此前均已标记）`,
          );
        }
      } else {
        toast.success(
          `探测完成：共 ${res.probedCount} 个，健康 ${res.healthyCount} 个，未发现封禁账号`,
        );
      }
    } catch (err) {
      toast.error("零积分封号探测失败: " + extractErrorMessage(err));
    } finally {
      setProbing(false);
    }
  };

  const handleReset = () => {
    setResult(null);
    setProbing(false);
    setResultFilter("all");
  };

  const handleClose = () => {
    if (probing) return;
    onOpenChange(false);
  };

  const filteredResults = useMemo(() => {
    if (!result) return [];
    const sorted = [...result.results].sort((a, b) => {
      const rank = (s: SuspensionProbeStatus) =>
        s === "suspended" ? 0 : s === "auth_failed" ? 1 : s === "inconclusive" ? 2 : 3;
      return rank(a.status) - rank(b.status) || a.credentialId - b.credentialId;
    });
    if (resultFilter === "suspended") {
      return sorted.filter((item) => item.status === "suspended");
    }
    if (resultFilter === "issues") {
      return sorted.filter((item) => item.status !== "healthy");
    }
    return sorted;
  }, [result, resultFilter]);

  const issueCount = result
    ? result.suspendedCount + result.authFailedCount + result.inconclusiveCount
    : 0;

  return (
    <Dialog open={open} onOpenChange={(next) => !probing && onOpenChange(next)}>
      <DialogContent className="max-w-md sm:max-w-xl p-0 gap-0 overflow-hidden">
        {/* Header */}
        <div className="border-b border-border bg-muted/30 px-6 py-5">
          <div className="flex items-start gap-3.5">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-500/20">
              <Radar className="h-5 w-5" />
            </div>
            <div className="min-w-0 flex-1">
              <DialogTitle className="text-base font-semibold leading-6 text-foreground flex items-center gap-2">
                <span>零积分封号实时预探针</span>
                <Badge
                  variant="outline"
                  className="border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 text-[10px] px-1.5 py-0 font-medium"
                >
                  0 积分消耗
                </Badge>
              </DialogTitle>
              <DialogDescription className="mt-1 text-xs text-muted-foreground leading-relaxed">
                向 AWS 对话端点发送无效探针模型 ID：健康账号在模型校验层返回 400（不触发推理扣费），暗封账号立即暴露 403 并在真实流量命中前自动隔离。
              </DialogDescription>
            </div>
          </div>
        </div>

        {/* Body */}
        <div className="p-6 space-y-5 text-xs max-h-[68vh] overflow-y-auto">
          {probing ? (
            <div className="py-12 flex flex-col items-center justify-center text-center space-y-3">
              <div className="relative">
                <div className="h-12 w-12 rounded-full border-2 border-rose-500/20 border-t-rose-500 animate-spin" />
                <Radar className="h-5 w-5 text-rose-500 absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2" />
              </div>
              <div>
                <p className="font-medium text-foreground text-sm">
                  正在执行实时零积分封号探测…
                </p>
                <p className="text-muted-foreground mt-1 text-xs">
                  按凭据专属代理并发探测（并发上限 4，单号超时 20 秒），请稍候
                </p>
              </div>
            </div>
          ) : result ? (
            <div className="space-y-4">
              {/* 四栏指标卡片 */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center">
                <div className="rounded-lg border border-border bg-card p-3">
                  <div className="text-[11px] text-muted-foreground">已探测</div>
                  <div className="mt-1 text-lg font-bold font-mono text-foreground">
                    {result.probedCount}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-card p-3">
                  <div className="text-[11px] text-muted-foreground">健康 (0 积分)</div>
                  <div className="mt-1 text-lg font-bold font-mono text-emerald-600 dark:text-emerald-400">
                    {result.healthyCount}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-card p-3">
                  <div className="text-[11px] text-muted-foreground">确认封禁</div>
                  <div
                    className={cn(
                      "mt-1 text-lg font-bold font-mono",
                      result.suspendedCount > 0
                        ? "text-rose-600 dark:text-rose-400 font-extrabold"
                        : "text-foreground",
                    )}
                  >
                    {result.suspendedCount}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-card p-3">
                  <div className="text-[11px] text-muted-foreground">认证失败 / 不确定</div>
                  <div className="mt-1 text-lg font-bold font-mono text-amber-600 dark:text-amber-400">
                    {result.authFailedCount} / {result.inconclusiveCount}
                  </div>
                </div>
              </div>

              {/* 结果状态提示条 */}
              {result.suspendedCount > 0 ? (
                <div className="rounded-lg border border-rose-500/30 bg-rose-500/[0.06] px-3.5 py-2.5 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <ShieldX className="h-4 w-4 text-rose-500 shrink-0" />
                    <span className="text-rose-700 dark:text-rose-300 leading-snug">
                      {ranAsDryRun
                        ? `演练模式检出 ${result.suspendedCount} 个封禁账号，未写入禁用状态。`
                        : result.newlyDisabledCount > 0
                          ? `已自动隔离 ${result.newlyDisabledCount} 个新封禁账号（共检出 ${result.suspendedCount} 个），不再参与调度与自愈。`
                          : `检出 ${result.suspendedCount} 个封禁账号，此前均已处于封禁隔离状态。`}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      handleClose();
                      navigateToBanSettings();
                    }}
                    className="text-primary hover:underline inline-flex items-center gap-0.5 shrink-0 font-medium cursor-pointer"
                  >
                    规则设置
                    <ExternalLink className="h-2.5 w-2.5" />
                  </button>
                </div>
              ) : (
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 px-3.5 py-2.5 flex items-center gap-2.5">
                  <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  <span className="text-emerald-700 dark:text-emerald-300 leading-snug">
                    本次探测未发现 AWS 封禁账号；认证失败或网络不确定条目不会误封账号。
                  </span>
                </div>
              )}

              {/* 明细筛选条 + 列表 */}
              {result.results.length > 0 && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-foreground">
                      逐凭据探测明细
                    </span>
                    <div className="flex items-center gap-1">
                      <Button
                        type="button"
                        size="sm"
                        variant={resultFilter === "all" ? "secondary" : "ghost"}
                        className="h-6 px-2 text-[11px]"
                        onClick={() => setResultFilter("all")}
                      >
                        全部 ({result.results.length})
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant={resultFilter === "suspended" ? "secondary" : "ghost"}
                        className="h-6 px-2 text-[11px]"
                        onClick={() => setResultFilter("suspended")}
                      >
                        仅封禁 ({result.suspendedCount})
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant={resultFilter === "issues" ? "secondary" : "ghost"}
                        className="h-6 px-2 text-[11px]"
                        onClick={() => setResultFilter("issues")}
                      >
                        异常 ({issueCount})
                      </Button>
                    </div>
                  </div>

                  <div className="rounded-lg border border-border divide-y divide-border max-h-56 overflow-y-auto bg-card">
                    {filteredResults.length === 0 ? (
                      <div className="px-3 py-6 text-center text-muted-foreground">
                        当前筛选下无记录
                      </div>
                    ) : (
                      filteredResults.map((item) => {
                        const meta = statusMeta(item.status);
                        const isNewlyDisabled = result.newlyDisabledIds.includes(
                          item.credentialId,
                        );
                        return (
                          <div
                            key={item.credentialId}
                            className="px-3 py-2 text-xs hover:bg-accent/40 space-y-1"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 min-w-0">
                                <span className="font-mono text-muted-foreground text-[11px] shrink-0">
                                  #{item.credentialId}
                                </span>
                                <span className="font-mono truncate max-w-[210px] text-foreground font-medium">
                                  {findLabel(item.credentialId)}
                                </span>
                              </div>
                              <div className="flex items-center gap-1.5 shrink-0">
                                {item.httpStatus !== undefined && (
                                  <span className="font-mono text-[10.5px] text-muted-foreground">
                                    HTTP {item.httpStatus}
                                  </span>
                                )}
                                <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
                                  {item.latencyMs}ms
                                </span>
                                <Badge
                                  variant="outline"
                                  className={cn(
                                    "text-[10px] px-1.5 py-0 h-4",
                                    meta.badgeClass,
                                  )}
                                >
                                  {meta.label}
                                </Badge>
                                {isNewlyDisabled && (
                                  <Badge
                                    variant="destructive"
                                    className="text-[10px] px-1.5 py-0 h-4 border-rose-500/30 bg-rose-500/15 text-rose-700 dark:text-rose-400 font-semibold"
                                  >
                                    新隔离
                                  </Badge>
                                )}
                              </div>
                            </div>
                            {item.detail && (
                              <div className="text-[10.5px] font-mono text-muted-foreground truncate pl-6">
                                {item.detail}
                              </div>
                            )}
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-4">
              {/* 探测范围选择 */}
              <div className="space-y-2">
                <label className="font-semibold text-foreground block">
                  选择探测范围
                </label>
                <div className="grid gap-2">
                  {/* 仅启用凭据（默认） */}
                  <div
                    onClick={() => setScope("enabled")}
                    className={cn(
                      "flex items-center justify-between p-3 rounded-lg border cursor-pointer transition-all select-none",
                      scope === "enabled"
                        ? "border-rose-500 bg-rose-500/[0.04] shadow-xs"
                        : "border-border hover:bg-muted/40 hover:border-border/80",
                    )}
                  >
                    <div className="flex items-center gap-2.5">
                      <div
                        className={cn(
                          "flex h-7 w-7 items-center justify-center rounded-md",
                          scope === "enabled"
                            ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                            : "bg-muted text-muted-foreground",
                        )}
                      >
                        <Zap className="h-4 w-4" />
                      </div>
                      <div>
                        <div className="font-medium text-foreground flex items-center gap-1.5">
                          全部已启用凭据
                          <span className="text-[10px] rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 px-1 py-0.2 font-medium">
                            推荐
                          </span>
                        </div>
                        <div className="text-[11px] text-muted-foreground mt-0.5">
                          在真实请求命中前，主动筛出仍在调度池中的暗封账号
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant="secondary" className="font-mono text-[11px]">
                        {enabledCount} 个
                      </Badge>
                      <div
                        className={cn(
                          "h-4 w-4 rounded-full border flex items-center justify-center transition-colors",
                          scope === "enabled"
                            ? "border-rose-500 bg-rose-500 text-white"
                            : "border-muted-foreground/30",
                        )}
                      >
                        {scope === "enabled" && <Check className="h-2.5 w-2.5 stroke-[3]" />}
                      </div>
                    </div>
                  </div>

                  {/* 全量凭据（含已禁用） */}
                  <div
                    onClick={() => setScope("all")}
                    className={cn(
                      "flex items-center justify-between p-3 rounded-lg border cursor-pointer transition-all select-none",
                      scope === "all"
                        ? "border-rose-500 bg-rose-500/[0.04] shadow-xs"
                        : "border-border hover:bg-muted/40 hover:border-border/80",
                    )}
                  >
                    <div className="flex items-center gap-2.5">
                      <div
                        className={cn(
                          "flex h-7 w-7 items-center justify-center rounded-md",
                          scope === "all"
                            ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                            : "bg-muted text-muted-foreground",
                        )}
                      >
                        <Boxes className="h-4 w-4" />
                      </div>
                      <div>
                        <div className="font-medium text-foreground">
                          全量凭据（含已禁用）
                        </div>
                        <div className="text-[11px] text-muted-foreground mt-0.5">
                          连同已禁用/超额账号一并实时核验，将确已封禁者升格为终态封禁
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant="secondary" className="font-mono text-[11px]">
                        {stateCounts.total} 个
                      </Badge>
                      <div
                        className={cn(
                          "h-4 w-4 rounded-full border flex items-center justify-center transition-colors",
                          scope === "all"
                            ? "border-rose-500 bg-rose-500 text-white"
                            : "border-muted-foreground/30",
                        )}
                      >
                        {scope === "all" && <Check className="h-2.5 w-2.5 stroke-[3]" />}
                      </div>
                    </div>
                  </div>

                  {/* 仅勾选凭据 */}
                  {isTargeted && (
                    <div
                      onClick={() => setScope("selected")}
                      className={cn(
                        "flex items-center justify-between p-3 rounded-lg border cursor-pointer transition-all select-none",
                        scope === "selected"
                          ? "border-rose-500 bg-rose-500/[0.04] shadow-xs"
                          : "border-border hover:bg-muted/40 hover:border-border/80",
                      )}
                    >
                      <div className="flex items-center gap-2.5">
                        <div
                          className={cn(
                            "flex h-7 w-7 items-center justify-center rounded-md",
                            scope === "selected"
                              ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                              : "bg-muted text-muted-foreground",
                          )}
                        >
                          <ShieldAlert className="h-4 w-4" />
                        </div>
                        <div>
                          <div className="font-medium text-foreground">
                            仅探测勾选的凭据
                          </div>
                          <div className="text-[11px] text-muted-foreground mt-0.5">
                            仅对当前列表勾选的凭据发起实时零积分探针
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge variant="secondary" className="font-mono text-[11px]">
                          {targetIds?.length} 个
                        </Badge>
                        <div
                          className={cn(
                            "h-4 w-4 rounded-full border flex items-center justify-center transition-colors",
                            scope === "selected"
                              ? "border-rose-500 bg-rose-500 text-white"
                              : "border-muted-foreground/30",
                          )}
                        >
                          {scope === "selected" && (
                            <Check className="h-2.5 w-2.5 stroke-[3]" />
                          )}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* 演练模式开关 */}
              <label className="flex items-start gap-2.5 rounded-lg border border-border/70 bg-muted/20 p-3 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={dryRun}
                  onChange={(e) => setDryRun(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 accent-rose-600 cursor-pointer"
                />
                <div className="space-y-0.5">
                  <div className="font-medium text-foreground">
                    演练模式（仅查看探测结果，不自动禁用）
                  </div>
                  <div className="text-[11px] text-muted-foreground leading-relaxed">
                    关闭时，命中封号特征（TEMPORARILY_SUSPENDED）的凭据将立刻标记为「账号封禁」并移出调度池；网络故障或 401/429/5xx 均不会误封。
                  </div>
                </div>
              </label>

              {/* 四态说明 */}
              <div className="rounded-lg border border-border/60 bg-background px-3 py-2.5 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px] text-muted-foreground">
                <div className="flex items-center gap-1.5">
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                  <span>400 无效模型 → 健康（0 积分）</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <ShieldX className="h-3.5 w-3.5 text-rose-500 shrink-0" />
                  <span>403 封禁特征 → 立即隔离</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-500 shrink-0" />
                  <span>401 令牌失效 → 认证失败不误封</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <HelpCircle className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                  <span>超时/代理/429/5xx → 不确定不误封</span>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="border-t border-border bg-muted/20 px-6 py-3.5 flex items-center justify-between">
          {result ? (
            <>
              <Button
                variant="ghost"
                size="sm"
                className="h-8 px-3 text-xs"
                onClick={handleReset}
              >
                重新探测
              </Button>
              <div className="flex items-center gap-2">
                {result.suspendedCount > 0 && !ranAsDryRun && onViewSuspended && (
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 px-3 text-xs gap-1.5 border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10"
                    onClick={() => {
                      handleClose();
                      onViewSuspended();
                    }}
                  >
                    查看封禁列表
                    <ArrowRight className="h-3 w-3" />
                  </Button>
                )}
                <Button
                  size="sm"
                  className="h-8 px-4 text-xs font-medium"
                  onClick={handleClose}
                >
                  完成
                </Button>
              </div>
            </>
          ) : (
            <>
              <Button
                variant="ghost"
                size="sm"
                className="h-8 px-3 text-xs text-muted-foreground"
                onClick={handleClose}
                disabled={probing}
              >
                取消
              </Button>
              <Button
                size="sm"
                className="h-8 px-4 text-xs font-medium bg-rose-600 hover:bg-rose-700 text-white gap-1.5 shadow-xs"
                onClick={handleStartProbe}
                disabled={probing}
              >
                <Radar className="h-3.5 w-3.5" />
                {dryRun ? "开始 0 积分演练探测" : "一键开始 0 积分探测"}
              </Button>
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
