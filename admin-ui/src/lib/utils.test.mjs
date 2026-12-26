import test from 'node:test'
import assert from 'node:assert/strict'
import {
  extractErrorMessage,
  isSafeHttpUrl,
  maskProxyUrl,
  parseError,
  parseLocalDateIso,
} from './utils.ts'

test('maskProxyUrl masks credentials while preserving scheme, host and special password chars', () => {
  assert.equal(
    maskProxyUrl('socks5://longuser1:supersecretpass@proxy.example.com:1080'),
    'socks5://lon****er1:sup****ass@proxy.example.com:1080',
  )
  assert.equal(
    maskProxyUrl('http://user:p@ss:word@10.0.0.1:8080'),
    'http://****:p@s****ord@10.0.0.1:8080',
  )
  assert.equal(
    maskProxyUrl('socks5h://u1:p1@127.0.0.1:1080'),
    'socks5h://****:****@127.0.0.1:1080',
  )
  assert.equal(
    maskProxyUrl('http://token123456@proxy.example.com:3128'),
    'http://tok****456@proxy.example.com:3128',
  )
  assert.equal(
    maskProxyUrl('http://proxy.example.com:8080'),
    'http://proxy.example.com:8080',
  )
  assert.equal(maskProxyUrl('direct'), 'direct')
})

test('isSafeHttpUrl allows only http/https URLs and rejects XSS/non-http schemes', () => {
  assert.equal(isSafeHttpUrl('https://github.com/ZyphrZero/kiro.rs/releases'), true)
  assert.equal(isSafeHttpUrl('  http://localhost:8990/oauth/callback?code=1  '), true)

  for (const bad of [
    null,
    undefined,
    '',
    '   ',
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'file:///etc/passwd',
    'ftp://example.com/file',
    '/relative/path',
    'not a url',
  ]) {
    assert.equal(isSafeHttpUrl(bad), false, `expected ${String(bad)} to be rejected`)
  }
})

test('extractErrorMessage and parseError extract structured backend, axios, Error and fallback messages', () => {
  const nestedAxios = {
    response: {
      data: {
        error: {
          type: 'upstream_error',
          message: '上游服务错误: 权限不足，无法获取使用额度: 403 Forbidden {"message":"AccessDenied"}',
        },
      },
    },
  }
  const parsedNested = parseError(nestedAxios)
  assert.equal(parsedNested.title, '权限不足，无法获取使用额度 (403)')
  assert.equal(parsedNested.detail, 'AccessDenied')
  assert.equal(parsedNested.type, 'upstream_error')
  assert.equal(extractErrorMessage(nestedAxios), '权限不足，无法获取使用额度 (403)')

  const colonAxios = {
    response: {
      data: {
        error: {
          message: '保存失败: 凭据 #7 不存在',
        },
      },
    },
  }
  assert.equal(extractErrorMessage(colonAxios), '凭据 #7 不存在')

  const trailingColonAxios = {
    response: {
      data: {
        error: {
          message: '保存失败: ',
        },
      },
    },
  }
  assert.equal(extractErrorMessage(trailingColonAxios), '保存失败')

  for (const businessMsg of [
    '分组已存在: teamA',
    '时间格式无效: 25:99（需 HH:MM）',
    '代理 URL 已存在: socks5://***@127.0.0.1:1080',
  ]) {
    assert.equal(
      extractErrorMessage({
        response: { data: { error: { message: businessMsg } } },
      }),
      businessMsg,
    )
  }

  assert.equal(extractErrorMessage(new Error('network timeout')), 'network timeout')
  assert.equal(extractErrorMessage('plain failure'), 'plain failure')
  assert.equal(extractErrorMessage(null), '未知错误')
  assert.equal(extractErrorMessage(undefined), '未知错误')
  assert.equal(extractErrorMessage({}), '未知错误')
})

test('parseLocalDateIso normalizes valid dates to ISO-8601 and throws with label on invalid input', () => {
  assert.equal(
    parseLocalDateIso('2026-04-01T12:30:00Z', '开始使用时间'),
    '2026-04-01T12:30:00.000Z',
  )

  const localParsed = parseLocalDateIso('  2026-04-01T12:30  ', '付款时间')
  assert.match(localParsed, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
  assert.equal(Number.isNaN(Date.parse(localParsed)), false)

  for (const invalid of ['', '   ', 'not-a-date', '2026-13-99T99:99']) {
    assert.throws(
      () => parseLocalDateIso(invalid, '到期时间'),
      /到期时间格式无效/,
    )
  }
})
