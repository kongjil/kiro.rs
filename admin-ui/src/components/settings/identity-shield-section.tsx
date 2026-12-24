import { useEffect, useRef, useState } from 'react'
import { Eye, EyeOff, RotateCcw, Save, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  SettingGroup,
  SettingRow,
  SettingSwitch,
  useFieldSaver,
} from '@/components/console/setting-row'
import { reportSaveError } from '@/components/settings/report-error'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { useConfirm } from '@/components/ui/confirm-dialog'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import {
  useIdentityShieldConfig,
  useSetIdentityShieldConfig,
} from '@/hooks/use-credentials'
import type { IdentityProbeAuthType } from '@/types/api'
import { extractErrorMessage } from '@/lib/utils'

function formatModelMap(map: Record<string, string> | undefined): string {
  if (!map) return ''
  return Object.entries(map)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n')
}

function parseModelMap(
  raw: string,
): { ok: true; value: Record<string, string> } | { ok: false; error: string } {
  const result: Record<string, string> = {}
  const lines = raw.split(/\r?\n/)
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx].trim()
    if (!line || line.startsWith('#')) continue
    const eq = line.indexOf('=')
    if (eq <= 0 || eq === line.length - 1) {
      return {
        ok: false,
        error: `第 ${idx + 1} 行模型映射格式无效，应为“源模型=纯血目标模型”`,
      }
    }
    const src = line.slice(0, eq).trim()
    const dst = line.slice(eq + 1).trim()
    if (!src || !dst) {
      return {
        ok: false,
        error: `第 ${idx + 1} 行模型映射存在空名称`,
      }
    }
    result[src] = dst
  }
  return { ok: true, value: result }
}

/**
 * 身份防自曝（v3.3 方案 A 本地零冲突护盾 + 方案 B 外置纯血探针微路由）。
 *
 * - 方案 A 开关即时生效并持久化到 config.json；分组 / Client Key 级别覆盖优先级更高
 *   （ClientKey > Group > Global）。
 * - 方案 B 涉及外置纯血上游 URL、API Key 与鉴权方式，采用显式表单提交热生效；
 *   密钥输入留空表示保留当前已保存密钥，点击「清空密钥」才显式移除。
 */
export function IdentityShieldSection() {
  const confirm = useConfirm()
  const { data, isLoading } = useIdentityShieldConfig()
  const mutation = useSetIdentityShieldConfig()
  const saver = useFieldSaver(mutation.mutate, reportSaveError)

  // 方案 B 表单草稿态
  const [routerEnabled, setRouterEnabled] = useState(false)
  const [baseUrl, setBaseUrl] = useState('')
  const [apiKeyDraft, setApiKeyDraft] = useState('')
  const [showKey, setShowKey] = useState(false)
  const [authType, setAuthType] = useState<IdentityProbeAuthType>('x-api-key')
  const [timeoutSecs, setTimeoutSecs] = useState('45')
  const [modelMapText, setModelMapText] = useState('')
  const [savingRouter, setSavingRouter] = useState(false)
  const lastSyncedRouterRef = useRef<string | null>(null)

  const syncFromServer = (cfg: typeof data) => {
    if (!cfg) return
    setRouterEnabled(cfg.probeRouter.enabled)
    setBaseUrl(cfg.probeRouter.baseUrl ?? '')
    setApiKeyDraft('')
    setShowKey(false)
    setAuthType(cfg.probeRouter.authType ?? 'x-api-key')
    setTimeoutSecs(String(cfg.probeRouter.timeoutSecs ?? 45))
    setModelMapText(formatModelMap(cfg.probeRouter.modelMap))
    lastSyncedRouterRef.current = JSON.stringify(cfg.probeRouter)
  }

  // 仅当方案 B 服务端配置本身变化时才回填表单，避免切换方案 A 开关时清空方案 B 未保存草稿
  useEffect(() => {
    if (!data) return
    const nextSig = JSON.stringify(data.probeRouter)
    if (lastSyncedRouterRef.current !== nextSig) {
      syncFromServer(data)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data])

  const shieldEnabled = data?.enabled ?? true
  const probeRouter = data?.probeRouter

  const statusBadge = () => {
    if (!probeRouter) return null
    if (probeRouter.active) {
      return <Badge variant="success">已生效（热路由运行中）</Badge>
    }
    if (probeRouter.enabled) {
      return <Badge variant="warning">已启用但待补全 URL / 密钥</Badge>
    }
    return <Badge variant="secondary">已关闭（仅运行方案 A）</Badge>
  }

  const handleSaveRouter = async () => {
    const trimmedUrl = baseUrl.trim()
    const parsedTimeout = Number(timeoutSecs)
    if (!Number.isInteger(parsedTimeout) || parsedTimeout < 5 || parsedTimeout > 600) {
      toast.error('超时时间需为 5–600 之间的整数（秒）')
      return
    }
    const parsedMap = parseModelMap(modelMapText)
    if (!parsedMap.ok) {
      toast.error(parsedMap.error)
      return
    }
    const trimmedKey = apiKeyDraft.trim()
    if (routerEnabled && !trimmedUrl) {
      toast.error('启用方案 B 前请先填写外置纯血 Claude 上游 Base URL')
      return
    }
    if (routerEnabled && !trimmedKey && !probeRouter?.apiKeySet) {
      toast.error('启用方案 B 前请先填写外置纯血 Claude API Key')
      return
    }

    setSavingRouter(true)
    try {
      const updated = await mutation.mutateAsync({
        probeRouter: {
          enabled: routerEnabled,
          baseUrl: trimmedUrl,
          ...(trimmedKey ? { apiKey: trimmedKey } : {}),
          authType,
          timeoutSecs: parsedTimeout,
          modelMap: parsedMap.value,
        },
      })
      setApiKeyDraft('')
      setShowKey(false)
      toast.success(
        updated.probeRouter.active
          ? '方案 B 外置纯血探针微路由已热更新并立即生效'
          : '方案 B 配置已热保存',
      )
    } catch (err) {
      toast.error('保存方案 B 配置失败：' + extractErrorMessage(err))
    } finally {
      setSavingRouter(false)
    }
  }

  const handleClearKey = async () => {
    const ok = await confirm({
      title: '清空外置纯血 API Key？',
      description:
        '清空后方案 B 将停止向上游纯血转发（即使开关仍开启），身份探针将静默回退到本地方案 A 护盾。',
      confirmText: '清空密钥',
      destructive: true,
    })
    if (!ok) return

    setSavingRouter(true)
    try {
      await mutation.mutateAsync({
        probeRouter: { clearApiKey: true },
      })
      setApiKeyDraft('')
      toast.success('外置纯血 API Key 已清空')
    } catch (err) {
      toast.error('清空密钥失败：' + extractErrorMessage(err))
    } finally {
      setSavingRouter(false)
    }
  }

  return (
    <div className="space-y-6">
      <SettingGroup
        title="身份防自曝（v3.3 方案 A · 本地零冲突护盾）"
        description="全局默认策略，即时生效并写入 config.json。分组或 Client Key 的显式覆盖优先于全局设置（ClientKey > Group > Global）。"
      >
        <SettingSwitch
          label="全局开启身份防自曝"
          hint="开启后对 Kiro 响应与思维链执行脱敏清洗，并屏蔽 toolu_bdrk_ 等 Bedrock 协议指纹"
          checked={shieldEnabled}
          onChange={(next) => saver.save('enabled', { enabled: next })}
          pending={saver.isSaving('enabled')}
          saved={saver.isSaved('enabled')}
          disabled={isLoading}
        />
        <SettingSwitch
          label="零冲突虚构诱饵与极性翻转"
          hint="命中身份探针时使用零百科虚构名替换并回显还原，自动跳过普通业务提问与第三方 Kiro IDE 知识问答"
          checked={data?.probePolarityEnabled ?? true}
          onChange={(next) =>
            saver.save('probePolarityEnabled', { probePolarityEnabled: next })
          }
          pending={saver.isSaving('probePolarityEnabled')}
          saved={saver.isSaved('probePolarityEnabled')}
          disabled={isLoading || !shieldEnabled}
        />
        <SettingSwitch
          label="清洗思考链（thinking）并在签名前重签"
          hint="保证 thinking 正文零自曝，同时保持 strict 签名校验与篡改 400 行为一致"
          checked={data?.replaceThinking ?? true}
          onChange={(next) =>
            saver.save('replaceThinking', { replaceThinking: next })
          }
          pending={saver.isSaving('replaceThinking')}
          saved={saver.isSaved('replaceThinking')}
          disabled={isLoading || !shieldEnabled}
        />
        <SettingSwitch
          label="启用 v3.3 多语言内置替换规则"
          hint="覆盖中/繁/英/日/韩/法/西/德/俄自称、思维链、编码变体与工具参数回显净化"
          checked={data?.builtinRulesEnabled ?? true}
          onChange={(next) =>
            saver.save('builtinRulesEnabled', { builtinRulesEnabled: next })
          }
          pending={saver.isSaving('builtinRulesEnabled')}
          saved={saver.isSaved('builtinRulesEnabled')}
          disabled={isLoading || !shieldEnabled}
        />
      </SettingGroup>

      <SettingGroup
        title="纯血 Claude 探针微路由（v3.3 方案 B · 外置上游热配置）"
        description="仅将高风险身份套话、数学/字母表侧信道与多模态识图探针（<1% 流量）实时分流到外置纯血 Claude 上游；普通开发流量 0% 触达。外置故障或超时时自动静默回退至方案 A。"
      >
        <SettingRow
          label="运行状态"
          hint={
            probeRouter?.effectiveTargetUrl
              ? `规范化转发目标：${probeRouter.effectiveTargetUrl}`
              : '填写外置纯血 Base URL 与 API Key 并开启开关后即可热生效，无需重启服务'
          }
        >
          {statusBadge()}
        </SettingRow>

        <SettingRow
          label="启用方案 B 探针微路由"
          hint="开启后对 /v1/messages、/cc/v1/messages、/v1/chat/completions 与 /v1/responses 统一生效"
        >
          <Switch
            checked={routerEnabled}
            disabled={isLoading || savingRouter}
            onCheckedChange={setRouterEnabled}
            aria-label="启用方案 B 探针微路由"
          />
        </SettingRow>

        <SettingRow
          label="外置纯血 Base URL"
          hint="支持填写根域名（如 https://api.example.com）、/v1 或完整 /v1/messages 路径，后端自动规范化"
        >
          <Input
            type="url"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="https://your-pure-claude.example.com"
            disabled={isLoading || savingRouter}
            spellCheck={false}
            className="console-num h-8 w-[min(22rem,75vw)] text-[12.5px]"
          />
        </SettingRow>

        <SettingRow
          label="外置纯血 API Key"
          hint={
            probeRouter?.apiKeySet
              ? `当前已保存密钥：${probeRouter.apiKeyPreview ?? '已配置'}（输入框留空并保存将保留原密钥，后端绝不回显明文）`
              : '尚未配置密钥；填入后点击下方「保存方案 B 配置」写入 config.json 并热加载'
          }
        >
          <div className="flex flex-wrap items-center gap-1.5">
            <div className="relative">
              <Input
                type={showKey ? 'text' : 'password'}
                value={apiKeyDraft}
                onChange={(e) => setApiKeyDraft(e.target.value)}
                placeholder={
                  probeRouter?.apiKeySet
                    ? '留空保留原密钥，输入新值即覆盖'
                    : '输入外置纯血 API Key'
                }
                disabled={isLoading || savingRouter}
                spellCheck={false}
                autoComplete="new-password"
                className="console-num h-8 w-[min(18rem,62vw)] pr-9 text-[12.5px]"
              />
              <Button
                type="button"
                size="icon"
                variant="ghost"
                onClick={() => setShowKey((v) => !v)}
                title={showKey ? '隐藏' : '显示'}
                className="absolute right-0.5 top-0.5 h-7 w-7"
              >
                {showKey ? (
                  <EyeOff className="h-3.5 w-3.5" />
                ) : (
                  <Eye className="h-3.5 w-3.5" />
                )}
              </Button>
            </div>
            {probeRouter?.apiKeySet && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={isLoading || savingRouter}
                onClick={handleClearKey}
                className="h-8 text-destructive hover:text-destructive"
              >
                <Trash2 className="h-3.5 w-3.5" />
                清空密钥
              </Button>
            )}
          </div>
        </SettingRow>

        <SettingRow
          label="上游鉴权请求头"
          hint="Anthropic 官方及绝大多数反代使用 x-api-key；OAuth / Bearer 网关请选择 bearer"
        >
          <div className="flex items-center gap-1.5" role="group" aria-label="上游鉴权请求头">
            <Button
              type="button"
              size="sm"
              variant={authType === 'x-api-key' ? 'default' : 'outline'}
              aria-pressed={authType === 'x-api-key'}
              disabled={isLoading || savingRouter}
              onClick={() => setAuthType('x-api-key')}
              className="h-8 text-xs"
            >
              x-api-key（默认）
            </Button>
            <Button
              type="button"
              size="sm"
              variant={authType === 'bearer' ? 'default' : 'outline'}
              aria-pressed={authType === 'bearer'}
              disabled={isLoading || savingRouter}
              onClick={() => setAuthType('bearer')}
              className="h-8 text-xs"
            >
              Authorization: Bearer
            </Button>
          </div>
        </SettingRow>

        <SettingRow
          label="纯血上游超时"
          hint="首字节或连接超过该秒数时立即静默回退至本地方案 A（范围 5–600 秒）"
        >
          <div className="flex items-center gap-1.5">
            <Input
              type="number"
              min={5}
              max={600}
              value={timeoutSecs}
              onChange={(e) => setTimeoutSecs(e.target.value)}
              disabled={isLoading || savingRouter}
              className="console-num h-8 w-24 text-[12.5px]"
            />
            <span className="text-xs text-muted-foreground">秒</span>
          </div>
        </SettingRow>

        <SettingRow
          label="模型名映射（可选）"
          hint="留空则透传请求原模型名；若外置纯血使用别名，每行一条“源模型=目标模型”"
        >
          <Textarea
            value={modelMapText}
            onChange={(e) => setModelMapText(e.target.value)}
            placeholder={'claude-opus-4-6=claude-opus-4-6\nclaude-sonnet-4-6=claude-sonnet-4-6'}
            disabled={isLoading || savingRouter}
            spellCheck={false}
            className="console-num min-h-[76px] w-[min(22rem,75vw)] text-[12px]"
          />
        </SettingRow>

        <div className="flex flex-wrap items-center justify-end gap-2 pt-3">
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={isLoading || savingRouter || !data}
            onClick={() => syncFromServer(data)}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            重置未保存修改
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={isLoading || savingRouter}
            onClick={handleSaveRouter}
          >
            <Save className="h-3.5 w-3.5" />
            {savingRouter ? '保存中…' : '保存方案 B 配置'}
          </Button>
        </div>
      </SettingGroup>
    </div>
  )
}
