#!/usr/bin/env node
/**
 * 版本号归一化的用例门禁（frontend/src/lib/utils.ts 的 normalizeVersion）。
 *
 * 为什么必须有：更新检查有三条来源，形态不一致 —— Tauri Updater 的 `update.version`
 * （来自 latest.json）是纯 semver `0.11.0`，而 GitHub API 的 `tag_name` 是 `v0.11.0`。
 * 界面模板统一写成 `v{v}`，任何一条来源忘了归一化就会渲染出「更新到 vv0.11.0」
 * （实测踩过：桌面端正常，Web / Docker 端双 v）。
 *
 * 三条不变量：
 *  1. 无论来源带不带 `v`，归一化后都不带 —— 模板 `v{v}` 才能稳定渲染成 `v0.11.0`；
 *  2. 空值/空白归一化为 undefined，不能返回空串（否则模板渲染出孤零零一个 `v`）；
 *  3. 只剥前导 `v`，不碰预发布后缀（`v0.11.0-beta.1` → `0.11.0-beta.1`）。
 *
 * 运行前提：Node >= 22.6（--experimental-strip-types 直接跑 .ts 源码）。
 * 用法：node --experimental-strip-types scripts/check-update-version.mjs
 *       （在仓库任意目录执行均可；退出码 0 通过 / 1 失败）
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { compareSemver, normalizeVersion } from '../frontend/src/lib/utils.ts'

let pass = 0
const cases = []
function t(name, fn) {
  cases.push([name, fn])
}

// ---------------------------------------------------------------- 形态归一

t('GitHub 的 tag_name 形态：v0.11.0 -> 0.11.0', () => {
  assert.equal(normalizeVersion('v0.11.0'), '0.11.0')
})

t('Tauri 的纯 semver 形态保持不变：0.11.0 -> 0.11.0', () => {
  assert.equal(normalizeVersion('0.11.0'), '0.11.0')
})

t('大写 V 前缀也剥掉', () => {
  assert.equal(normalizeVersion('V1.2.3'), '1.2.3')
})

t('两侧空白先 trim', () => {
  assert.equal(normalizeVersion('  v0.11.0  '), '0.11.0')
})

// ---------------------------------------------------------------- 空值语义

t('空串 -> undefined（不是空串，避免模板渲染出孤零零的 v）', () => {
  assert.equal(normalizeVersion(''), undefined)
})

t('纯空白 -> undefined', () => {
  assert.equal(normalizeVersion('   '), undefined)
})

t('null / undefined -> undefined', () => {
  assert.equal(normalizeVersion(null), undefined)
  assert.equal(normalizeVersion(undefined), undefined)
})

// ---------------------------------------------------------------- 边界

t('预发布后缀不被破坏：v0.11.0-beta.1 -> 0.11.0-beta.1', () => {
  assert.equal(normalizeVersion('v0.11.0-beta.1'), '0.11.0-beta.1')
})

t('只剥一个前导 v（GitHub tag 不会有第二个）', () => {
  assert.equal(normalizeVersion('vv0.11.0'), 'v0.11.0')
})

t('幂等：归一化两次结果相同', () => {
  assert.equal(normalizeVersion(normalizeVersion('v1.2.3')), '1.2.3')
})

// ------------------------------------------- 核心不变量：与 i18n 模板/Release 链接联调

t('模板 `v{v}` + 三条来源，都必须渲染成 v0.11.0（不得出现 vv）', () => {
  // 与 i18n 的 'layout.updateTo': '更新到 v{v}' 同形
  const render = (v) => `更新到 v${normalizeVersion(v) ?? ''}`
  assert.equal(render('0.11.0'), '更新到 v0.11.0') // Tauri latest.json
  assert.equal(render('v0.11.0'), '更新到 v0.11.0') // GitHub tag_name
  assert.equal(render('v0.11.0\n'), '更新到 v0.11.0') // 带尾随空白
})

t('Release 链接需要 tag 形态：显式拼 v 后为 /tag/v0.11.0', () => {
  const url = (v) =>
    `https://github.com/xiaYuTian11/maskit/releases/tag/v${normalizeVersion(v) ?? ''}`
  assert.equal(url('v0.11.0'), 'https://github.com/xiaYuTian11/maskit/releases/tag/v0.11.0')
  assert.equal(url('0.11.0'), 'https://github.com/xiaYuTian11/maskit/releases/tag/v0.11.0')
})

// ------------------------------------------------- 完整 SemVer（含预发布）

t('正式版大于同号预发布：0.22.0 > 0.22.0-beta.2', () => {
  assert.ok(compareSemver('0.22.0', '0.22.0-beta.2') > 0)
  assert.ok(compareSemver('0.22.0-beta.2', '0.22.0') < 0)
})

t('预发布序号按数值比较：beta.10 > beta.2', () => {
  assert.ok(compareSemver('0.23.0-beta.10', '0.23.0-beta.2') > 0)
})

t('数字段小于字母数字段：beta.1 < beta.alpha', () => {
  assert.ok(compareSemver('1.0.0-beta.1', '1.0.0-beta.alpha') < 0)
})

t('段数少者更小：beta < beta.1', () => {
  assert.ok(compareSemver('1.0.0-beta', '1.0.0-beta.1') < 0)
})

t('主次修订优先于预发布标记：0.23.0-beta.1 > 0.22.9', () => {
  assert.ok(compareSemver('0.23.0-beta.1', '0.22.9') > 0)
})

t('关键回归：关掉 Beta 后稳定源低版本不得被判为新版（0.22.9 vs 0.23.0-beta.1）', () => {
  // 旧实现按 `.` 切开 parseInt，`0-beta` → 0，会得出「0.22.9 是更新」→ 降级
  assert.ok(compareSemver('0.22.9', '0.23.0-beta.1') < 0)
  // 同号时正式版大于自己的预发布（0.22.0 > 0.22.0-beta.1），也不会被判成降级
  assert.ok(compareSemver('0.22.0', '0.22.0-beta.1') > 0)
})

t('v 前缀与相等版本', () => {
  assert.equal(compareSemver('v0.23.0', '0.23.0'), 0)
  assert.equal(compareSemver('0.23.0-beta.1', '0.23.0-beta.1'), 0)
})

t('构建元数据不参与优先级比较', () => {
  assert.equal(compareSemver('0.23.0+build.7', '0.23.0+build.9'), 0)
})

t('非法版本返回 0（不参与排序、不抛异常）', () => {
  assert.equal(compareSemver('not-a-version', '0.23.0'), 0)
  assert.equal(compareSemver(undefined, '0.23.0'), 0)
})

// ------------------------------------------------- 契约：Beta 选中正式版时清单地址必须保留
// tauri.ts 的 checkUpdate 会把引擎返回的 manifest_url 无条件回填给安装流程，
// 否则 Beta 通道选中更高正式版（清单为 /<tag>/latest.json）时会丢清单地址，
// 安装阶段回落 releases/latest，与用户确认的版本不一致（Rust 会拒绝安装）。
t('Beta 选中更高正式版时清单地址必须保留（源码级：无条件回填）', () => {
  // 真实实现是 tauri.ts 的 checkUpdate：引擎在 Beta 通道里可能选出更高的正式版，
  // 此时清单是 /<tag>/latest.json 且 prerelease=false。若回填被写成
  // `if (prerelease) merged.manifest_url = ...`，安装阶段就会丢清单地址、回落到
  // releases/latest，与用户确认的版本不一致（Rust 会拒绝安装）。
  // 这里补充源码结构校验，行为用例在下方用合成 IPC 与网络适配器执行真实函数。
  const src = readFileSync(new URL('../frontend/src/lib/tauri.ts', import.meta.url), 'utf-8')
  const anchor = 'const merged: UpdateCheck = {'
  const assign = 'merged.manifest_url = manifestUrl'
  const anchorAt = src.indexOf(anchor)
  const assignAt = src.indexOf(assign)
  assert.ok(anchorAt >= 0, '找不到 checkUpdate 里的 merged 结果构造')
  assert.ok(assignAt > anchorAt, 'manifest_url 必须无条件回填（不得缺失或被条件包裹）')
  // 从结果对象构造到赋值之间若出现 `if (`，说明回填被放进了条件分支
  // （典型回归：只在 prerelease 为真时回填 → Beta 选中更高正式版时丢清单地址）。
  const between = src.slice(anchorAt, assignAt)
  assert.ok(!/\bif\s*\(/.test(between), 'manifest_url 回填不得被任何条件包裹')
  // 安装仍必须绑定用户看到的版本（Rust 侧 expected_version 必填核对）
  const card = readFileSync(
    new URL('../frontend/src/components/settings/AboutUpdateCard.tsx', import.meta.url),
    'utf-8',
  )
  assert.match(
    card,
    /installUpdate\(want\?\.version, want\?\.manifest_url\)/,
    '安装必须把用户确认的版本与清单地址一起回传',
  )
})

// Run the actual desktop function with synthetic IPC/network adapters; no user engine is contacted.
const ts = createRequire(new URL('../frontend/package.json', import.meta.url))('typescript')
const updateSource = readFileSync(new URL('../frontend/src/lib/tauri.ts', import.meta.url), 'utf-8')
const sourceFile = ts.createSourceFile('tauri.ts', updateSource, ts.ScriptTarget.Latest, true)
const updateFunction = sourceFile.statements.find((n) => ts.isFunctionDeclaration(n) && n.name?.text === 'checkUpdate')
assert.ok(updateFunction, 'checkUpdate implementation missing')
const updateJs = ts.transpileModule(updateFunction.getText(sourceFile).replace(/^export\s+/, ''), {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None },
}).outputText
const makeDesktopCheck = (fetch, ipc) => new Function(
  'isTauri', 'shieldFetch', 'invoke', 'normalizeVersion', 'compareSemver',
  `${updateJs}; return checkUpdate`,
)(() => true, fetch, ipc, normalizeVersion, compareSemver)

t('Beta 网络失败如实报错，不拿稳定通道结果冒充', async () => {
  let ipcCalls = 0
  const check = makeDesktopCheck(async () => { throw new Error('synthetic unavailable') }, async () => { ipcCalls++; return { ok: true } })
  const r = await check('0.23.0-beta.1', true)
  assert.equal(r.ok, false)
  assert.match(r.error, /synthetic unavailable/)
  assert.equal(ipcCalls, 0)
})
t('Beta 清单缺失拒绝检查，不回落到 latest', async () => {
  const check = makeDesktopCheck(async () => ({ version: '0.24.0-beta.1' }), async () => { throw new Error('IPC must not run') })
  const r = await check('0.23.0-beta.1', true)
  assert.equal(r.ok, false)
  assert.match(r.error, /manifest unavailable/)
})
t('Beta 与更高正式版的安装清单均锁定到检查选中的 tag', async () => {
  for (const [version, name, prerelease] of [['0.24.0-beta.1', 'beta.json', true], ['0.24.0', 'latest.json', false]]) {
    const manifest = `https://github.com/xiaYuTian11/maskit/releases/download/v${version}/${name}`
    const check = makeDesktopCheck(async (url) => {
      assert.equal(url, '/api/update/check?include_beta=1')
      return { manifest_url: manifest, prerelease }
    }, async (command, args) => {
      assert.equal(command, 'check_update')
      assert.equal(args.manifestUrl, manifest)
      return { ok: true, has_update: true, version }
    })
    const r = await check('0.23.0-beta.1', true)
    assert.equal(r.manifest_url, manifest)
    assert.equal(Boolean(r.prerelease), prerelease)
  }
})
t('默认稳定通道不请求 Beta 列表', async () => {
  const check = makeDesktopCheck(async () => { throw new Error('Beta must not run') }, async (command, args) => {
    assert.equal(command, 'check_update')
    assert.equal(args, undefined)
    return { ok: true, has_update: false }
  })
  assert.equal((await check('0.23.0-beta.1')).ok, true)
})

let failed = 0
for (const [name, fn] of cases) {
  try {
    await fn()
    pass += 1
    console.log(`  ok   ${name}`)
  } catch (err) {
    failed += 1
    console.error(`  FAIL ${name}\n       ${err && err.message ? err.message : err}`)
  }
}
console.log(`check-update-version: ${pass}/${cases.length} passed`)
process.exit(failed ? 1 : 0)
