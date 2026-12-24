import { useState, useEffect, useRef } from 'react'
import { toast } from 'sonner'
import { ExternalLink, Copy, Loader2, CheckCircle, Check } from 'lucide-react'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { RegionSelect } from '@/components/region-select'
import { startIdcLogin, pollIdcLogin } from '@/api/credentials'
import type { StartIdcLoginResponse } from '@/types/api'
import { copyToClipboard, extractErrorMessage, isSafeHttpUrl } from '@/lib/utils'

const MAX_CONSECUTIVE_POLL_ERRORS = 5

interface IdcLoginDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSuccess: () => void
  /** 登录模式：'builder-id' 为 AWS Builder ID；'enterprise' 为企业 IAM Identity Center SSO */
  mode?: 'builder-id' | 'enterprise'
}

type Step = 'form' | 'waiting' | 'done'

export function IdcLoginDialog({ open, onOpenChange, onSuccess, mode = 'builder-id' }: IdcLoginDialogProps) {
  const isEnterprise = mode === 'enterprise'
  const [step, setStep] = useState<Step>('form')
  const [region, setRegion] = useState('us-east-1')
  const [startUrl, setStartUrl] = useState('')
  const [email, setEmail] = useState('')
  const [incognito, setIncognito] = useState(false)
  const [linkCopied, setLinkCopied] = useState(false)
  const [isStarting, setIsStarting] = useState(false)
  const [session, setSession] = useState<StartIdcLoginResponse | null>(null)
  const [credentialId, setCredentialId] = useState<number | null>(null)
  const pollTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const pollGenRef = useRef(0)

  const stopPolling = () => {
    pollGenRef.current += 1
    if (pollTimerRef.current) {
      clearTimeout(pollTimerRef.current)
      pollTimerRef.current = null
    }
  }

  // 清理轮询定时器（组件卸载或父级关闭时均停止）
  useEffect(() => {
    if (!open) stopPolling()
  }, [open])

  useEffect(() => {
    return () => {
      stopPolling()
    }
  }, [])

  // 对话框关闭时重置状态
  const handleOpenChange = (v: boolean) => {
    if (!v) {
      stopPolling()
      setStep('form')
      setSession(null)
      setCredentialId(null)
      setIsStarting(false)
      setLinkCopied(false)
    }
    onOpenChange(v)
  }

  /** 复制验证链接到剪贴板（无痕模式下让用户手动在无痕窗口打开） */
  const copyVerificationUrl = async (resp: StartIdcLoginResponse) => {
    const url = resp.verificationUriComplete ?? resp.verificationUri
    const ok = await copyToClipboard(url)
    if (ok) {
      setLinkCopied(true)
      setTimeout(() => setLinkCopied(false), 2000)
      toast.success('登录链接已复制，请在无痕窗口粘贴打开')
    } else {
      toast.error('复制失败，请手动复制链接')
    }
  }

  const handleStart = async () => {
    if (!region.trim()) {
      toast.error('请填写 SSO 区域')
      return
    }
    if (isEnterprise && !startUrl.trim()) {
      toast.error('请填写 SSO Start URL')
      return
    }
    setIsStarting(true)
    try {
      const resp = await startIdcLogin({
        region: region.trim(),
        startUrl: startUrl.trim() || undefined,
        email: email.trim() || undefined,
      })
      setSession(resp)
      setStep('waiting')
      if (incognito) {
        await copyVerificationUrl(resp)
      }
      stopPolling()
      schedulePoll(resp.sessionId, resp.pollInterval, pollGenRef.current, 0)
    } catch (e) {
      toast.error('发起登录失败：' + extractErrorMessage(e))
    } finally {
      setIsStarting(false)
    }
  }

  const schedulePoll = (sessionId: string, interval: number, gen: number, consecutiveErrors: number) => {
    pollTimerRef.current = setTimeout(async () => {
      if (pollGenRef.current !== gen) return
      try {
        const result = await pollIdcLogin(sessionId)
        if (pollGenRef.current !== gen) return
        if (result.status === 'pending') {
          schedulePoll(sessionId, interval, gen, 0)
        } else if (result.status === 'success') {
          setCredentialId(result.credentialId)
          setStep('done')
          onSuccess()
          toast.success(`登录成功，已添加凭据 #${result.credentialId}`)
        } else {
          toast.error('授权已过期，请重新发起登录')
          setStep('form')
          setSession(null)
        }
      } catch (e) {
        if (pollGenRef.current !== gen) return
        const nextErrors = consecutiveErrors + 1
        if (nextErrors >= MAX_CONSECUTIVE_POLL_ERRORS) {
          toast.error(`连续轮询失败 ${nextErrors} 次，已停止等待：${extractErrorMessage(e)}`)
          setStep('form')
          setSession(null)
          return
        }
        if (nextErrors === 1) {
          toast.error('轮询状态失败，正在重试：' + extractErrorMessage(e))
        }
        schedulePoll(sessionId, interval, gen, nextErrors)
      }
    }, interval * 1000)
  }

  const copyCode = async () => {
    if (!session) return
    const ok = await copyToClipboard(session.userCode)
    if (ok) toast.success('验证码已复制')
    else toast.error('复制失败，请手动复制验证码')
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            {isEnterprise ? 'Enterprise IAM Identity Center SSO 登录' : 'AWS SSO / Builder ID 登录'}
          </DialogTitle>
          <DialogDescription>
            {isEnterprise
              ? '填写组织的 SSO Start URL 与区域，通过设备授权流程添加企业凭据。'
              : '通过 AWS Identity Center 设备授权流程添加凭据，无需手动导出 refreshToken。'}
          </DialogDescription>
        </DialogHeader>

        {step === 'form' && isEnterprise && (
          <div className="space-y-4 py-2">
            <p className="rounded-lg border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
              使用工作邮箱（Microsoft Entra ID / Okta 等外部 IdP）或 Kiro 组织入口登录时，请直接选择「Kiro 账号登录」并在页面中点击 Sign in with your organization。
            </p>
            <div className="space-y-1.5">
              <label htmlFor="idc-start-url" className="text-sm font-medium">
                SSO Start URL
              </label>
              <Input
                id="idc-start-url"
                placeholder="https://your-org.awsapps.com/start"
                value={startUrl}
                onChange={(e) => setStartUrl(e.target.value)}
                autoComplete="off"
                data-lpignore="true"
                data-1p-ignore="true"
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="idc-region" className="text-sm font-medium">SSO 区域</label>
              <RegionSelect value={region} onChange={setRegion} />
            </div>
          </div>
        )}

        {step === 'form' && !isEnterprise && (
          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <label htmlFor="idc-region" className="text-sm font-medium">AWS Region</label>
              <RegionSelect value={region} onChange={setRegion} />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="idc-start-url" className="text-sm font-medium">
                SSO Start URL
                <span className="ml-1 text-xs text-muted-foreground">
                  （留空使用 AWS Builder ID）
                </span>
              </label>
              <Input
                id="idc-start-url"
                placeholder="https://view.awsapps.com/start"
                value={startUrl}
                onChange={(e) => setStartUrl(e.target.value)}
                autoComplete="off"
                data-lpignore="true"
                data-1p-ignore="true"
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="idc-email" className="text-sm font-medium">邮箱（可选）</label>
              <Input
                id="idc-email"
                placeholder="user@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                autoComplete="off"
                data-lpignore="true"
                data-1p-ignore="true"
              />
            </div>
          </div>
        )}

        {step === 'form' && (
          <label className="flex items-start gap-2 rounded-lg border bg-muted/40 p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={incognito}
              onChange={(e) => setIncognito(e.target.checked)}
              className="mt-0.5 h-4 w-4 shrink-0 accent-primary"
            />
            <span className="text-sm">
              <span className="font-medium">使用无痕窗口登录</span>
              <span className="mt-0.5 block text-xs text-muted-foreground">
                发起后复制验证链接，自行用浏览器无痕/隐身窗口（Ctrl+Shift+N）打开，
                避免与当前已登录的 AWS 账号串号。
              </span>
            </span>
          </label>
        )}

        {step === 'waiting' && session && (
          <div className="space-y-4 py-2">
            <div className="rounded-lg border bg-muted/50 p-4 text-center space-y-3">
              {incognito ? (
                <>
                  <p className="text-sm text-muted-foreground">
                    验证链接已复制。请新开一个
                    <span className="font-medium text-foreground">无痕 / 隐身窗口</span>
                    （Ctrl+Shift+N，Safari 为 ⌘+Shift+N），粘贴打开并完成授权。
                  </p>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => copyVerificationUrl(session)}
                  >
                    {linkCopied ? (
                      <Check className="h-3.5 w-3.5" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {linkCopied ? '已复制' : '复制验证链接'}
                  </Button>
                </>
              ) : (
                <>
                  <p className="text-sm text-muted-foreground">在浏览器中访问以下地址并输入验证码</p>
                  {isSafeHttpUrl(session.verificationUriComplete ?? session.verificationUri) && (
                    <a
                      href={session.verificationUriComplete ?? session.verificationUri}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 text-sm font-medium text-primary hover:underline"
                    >
                      {session.verificationUri}
                      <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  )}
                </>
              )}
              <div className="flex items-center justify-center gap-2">
                <span className="font-mono text-2xl font-bold tracking-widest">
                  {session.userCode}
                </span>
                <Button variant="ghost" size="icon" className="h-7 w-7" onClick={copyCode}>
                  <Copy className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin" />
              正在等待授权，请在浏览器中完成登录…
            </div>
          </div>
        )}

        {step === 'done' && (
          <div className="flex flex-col items-center gap-3 py-4">
            <CheckCircle className="h-10 w-10 text-green-500" />
            <p className="text-sm font-medium">登录成功</p>
            <p className="text-xs text-muted-foreground">
              凭据 #{credentialId} 已添加并启用
            </p>
          </div>
        )}

        <DialogFooter>
          {step === 'form' && (
            <Button onClick={handleStart} disabled={isStarting}>
              {isStarting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              发起登录
            </Button>
          )}
          {step === 'waiting' && (
            <Button variant="outline" onClick={() => handleOpenChange(false)}>
              取消
            </Button>
          )}
          {step === 'done' && (
            <Button onClick={() => handleOpenChange(false)}>关闭</Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
