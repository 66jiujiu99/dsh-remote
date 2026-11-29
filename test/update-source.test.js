// 自更新来源解析：specifier 分类、fail-closed、fork 探测与 fork 归档安装。
//
// 背景（真实故障，2026-11-29）：旧实现把来源写死成 npm 上的 `dsh-remote`，
// 而 profile 里实际装的是 `github:66jiujiu99/dsh-remote#<sha>`。
// `1.6.2 > 1.6.0-fork.1` 恒成立 → 自更新用上游包覆盖了 fork 的
// `lib/main.js` / `pool.js` / `openssh.js` / `client.js`，代理语义退化、设置页
// 选项消失。这些用例把两条不变量钉住：
//   1. 来源只从安装上下文推断，判不出来就不更新（fail-closed）；
//   2. 来源是 fork 时，**永不**采用 npm 上更高的版本。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { gzipSync } from 'node:zlib'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'

import {
  compareVersions,
  fetchGithubLatest,
  findProfileManifest,
  githubCommitUrl,
  githubRawPackageUrl,
  githubTarballUrl,
  gtVersion,
  isNpmRange,
  parseInstallSpec,
  resolveUpdateSource,
} from '../lib/update-source.js'
import { applyUpdate, fetchLatestVersion, isInstalledCopy, selfDir } from '../lib/update.js'

const SHA = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
const FORK_SPEC = `github:66jiujiu99/dsh-remote#${SHA}`

// ── fabricated tarball（POSIX ustar，任意根目录）─────────────────────────

function tarHeader(name, size) {
  const h = Buffer.alloc(512)
  h.write(name, 0, 100, 'utf8')
  h.write('000644 \0', 100, 8, 'ascii')
  h.write('000000 \0', 108, 8, 'ascii')
  h.write('000000 \0', 116, 8, 'ascii')
  h.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
  h.write('00000000000\0', 136, 12, 'ascii')
  h.write('        ', 148, 8, 'ascii')
  h.write('0', 156, 1, 'ascii')
  h.write('ustar\0', 257, 6, 'ascii')
  h.write('00', 263, 2, 'ascii')
  let sum = 0
  for (const b of h) sum += b
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return h
}

/** Build a gzipped tar whose entries live under `root/` (npm: package, GitHub: repo-sha). */
function makeTarball(files, root = 'package') {
  const chunks = []
  for (const [rel, content] of Object.entries(files)) {
    const data = Buffer.from(content)
    chunks.push(tarHeader(root + '/' + rel, data.length), data)
    const pad = Math.ceil(data.length / 512) * 512 - data.length
    if (pad) chunks.push(Buffer.alloc(pad))
  }
  chunks.push(Buffer.alloc(1024))
  return gzipSync(Buffer.concat(chunks))
}

const NEW_INDEX = '// NEW INDEX\n' + 'x'.repeat(180) + '\n'
const NEW_CLIENT = '// NEW CLIENT\n' + 'y'.repeat(180) + '\n'

/** 一个 fork 归档 + 对应的 GitHub 假响应（api 提交 → raw package.json → codeload）。 */
function githubFetch({ version = '1.6.3-fork.1', commit = SHA, name = 'dsh-remote', tarball, commitStatus = 200, rawStatus = 200 } = {}) {
  const calls = []
  const archive = tarball || makeTarball({
    'lib/index.js': NEW_INDEX,
    'lib/client.js': NEW_CLIENT,
    'package.json': JSON.stringify({ name: 'dsh-remote', version }),
  }, `dsh-remote-${commit}`)
  const impl = async (url) => {
    calls.push(String(url))
    if (String(url).includes('api.github.com')) {
      return { ok: commitStatus >= 200 && commitStatus < 300, status: commitStatus, json: async () => ({ sha: commit }) }
    }
    if (String(url).includes('raw.githubusercontent.com')) {
      return { ok: rawStatus >= 200 && rawStatus < 300, status: rawStatus, json: async () => ({ name, version }) }
    }
    return {
      ok: true,
      status: 200,
      json: async () => ({}),
      arrayBuffer: async () => archive.buffer.slice(archive.byteOffset, archive.byteOffset + archive.byteLength),
    }
  }
  impl.calls = calls
  return impl
}

/** 一个装好旧版本的临时安装目录（带 lib/ 与 package.json）。 */
function makeInstall({ version = '1.6.2', extra = {} } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'dsh-remote-src-'))
  mkdirSync(path.join(dir, 'lib'), { recursive: true })
  writeFileSync(path.join(dir, 'lib', 'index.js'), '// OLD INDEX\n' + 'o'.repeat(180) + '\n')
  writeFileSync(path.join(dir, 'lib', 'client.js'), '// OLD CLIENT\n' + 'c'.repeat(180) + '\n')
  for (const [rel, content] of Object.entries(extra)) writeFileSync(path.join(dir, rel), content)
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'dsh-remote', version }, null, 2))
  return dir
}

/** 伪造一份 profile：<root>/profiles/desktop/{package.json,node_modules/dsh-remote}。 */
function makeProfile(specifier, { dep = true, name = 'desktop' } = {}) {
  const root = mkdtempSync(path.join(tmpdir(), 'dsh-profile-'))
  const profileDir = path.join(root, 'profiles', 'desktop')
  const pluginDir = path.join(profileDir, 'node_modules', 'dsh-remote')
  mkdirSync(path.join(pluginDir, 'lib'), { recursive: true })
  writeFileSync(path.join(pluginDir, 'package.json'), JSON.stringify({ name: 'dsh-remote', version: '1.6.3-fork.1' }))
  writeFileSync(path.join(profileDir, 'package.json'), JSON.stringify({
    name,
    dependencies: dep ? { 'dsh-remote': specifier, 'other-plugin': '1.0.0' } : { 'other-plugin': '1.0.0' },
  }))
  return { root, profileDir, pluginDir }
}

// ── specifier 解析 ───────────────────────────────────────────────────────

test('parseInstallSpec recognizes the fork source in all GitHub spellings', () => {
  const shorthand = parseInstallSpec(FORK_SPEC)
  assert.deepEqual([shorthand.kind, shorthand.owner, shorthand.repo, shorthand.ref], ['github', '66jiujiu99', 'dsh-remote', SHA])

  const noRef = parseInstallSpec('github:66jiujiu99/dsh-remote')
  assert.deepEqual([noRef.kind, noRef.ref], ['github', ''], '无 ref 时探测默认分支')

  const https = parseInstallSpec('git+https://github.com/66jiujiu99/dsh-remote.git#main')
  assert.deepEqual([https.kind, https.owner, https.repo, https.ref], ['github', '66jiujiu99', 'dsh-remote', 'main'])

  const plain = parseInstallSpec('https://github.com/66jiujiu99/dsh-remote')
  assert.deepEqual([plain.kind, plain.owner, plain.repo], ['github', '66jiujiu99', 'dsh-remote'])

  const ssh = parseInstallSpec('git+ssh://git@github.com/66jiujiu99/dsh-remote.git#feature/proxy')
  assert.deepEqual([ssh.kind, ssh.ref], ['github', 'feature/proxy'])
})

test('parseInstallSpec treats ordinary semver ranges as the npm source', () => {
  for (const spec of ['1.6.2', '^1.6.0', '~1.2', '>=1.0.0 <2', '1.x', 'latest', '*', '1.6.2 || 2.0.0']) {
    assert.deepEqual(parseInstallSpec(spec), { kind: 'npm', specifier: spec }, `${spec} must go to npm`)
  }
})

test('parseInstallSpec keeps local development installs out of auto-update', () => {
  for (const spec of ['link:C:/Data/deepseek/dsh-remote', 'link:../dsh-remote', 'file:../dsh-remote', 'workspace:*', './dsh-remote', '../dsh-remote', 'C:\\Data\\deepseek\\dsh-remote', '/opt/dsh-remote']) {
    const parsed = parseInstallSpec(spec)
    assert.equal(parsed.kind, 'local', `${spec} must be a local install`)
    assert.match(parsed.reason, /本地|源码/)
  }
})

test('parseInstallSpec fails closed on missing or malformed specifiers', () => {
  for (const spec of [undefined, null, '', '   ']) {
    const parsed = parseInstallSpec(spec)
    assert.equal(parsed.kind, 'unknown')
    assert.ok(parsed.reason, 'fail-closed must carry a reason for the status panel')
  }
  for (const spec of ['gitlab:owner/repo', 'npm:other@1', '1.2.3.4', 'foo bar', 'github:onlyowner', 'github:owner/repo#bad ref', 'github:../repo']) {
    const parsed = parseInstallSpec(spec)
    assert.equal(parsed.kind, 'unknown', `${spec} must not be treated as a source`)
    assert.ok(parsed.reason)
  }
})

test('isNpmRange only accepts shapes npm itself resolves', () => {
  assert.equal(isNpmRange('^1.6.0'), true)
  assert.equal(isNpmRange('1.2.3.4'), false)
  assert.equal(isNpmRange('github:o/r'), false)
  assert.equal(isNpmRange(''), false)
})

test('compareVersions implements semver prerelease ordering', () => {
  assert.equal(compareVersions('1.6.3-fork.1', '1.6.2'), 1)
  assert.equal(compareVersions('1.6.2', '1.6.3-fork.1'), -1)
  assert.equal(compareVersions('1.6.0-fork.1', '1.6.0'), -1)
  assert.equal(compareVersions('1.6.3-fork.10', '1.6.3-fork.2'), 1)
  assert.equal(compareVersions('1.6.3-fork.1', '1.6.3-fork.1'), 0)
  assert.equal(gtVersion('1.6.3-fork.1', '1.6.2'), true)
})

// ── 安装上下文 ───────────────────────────────────────────────────────────

test('findProfileManifest walks up from node_modules/dsh-remote to the profile', () => {
  const { root, profileDir, pluginDir } = makeProfile(FORK_SPEC)
  try {
    const found = findProfileManifest(pluginDir)
    assert.equal(found.dir, profileDir)
    assert.equal(found.specifier, FORK_SPEC)
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('findProfileManifest never mistakes node_modules itself for the profile', () => {
  const { root, profileDir, pluginDir } = makeProfile(FORK_SPEC)
  try {
    // node_modules 里放一份"看起来像 profile"的 manifest：若把它当 profile，
    // 就会读到错误的来源（这正是修 bug 时最容易写错的一步）。
    writeFileSync(path.join(profileDir, 'node_modules', 'package.json'), JSON.stringify({ name: 'nm', dependencies: { 'dsh-remote': '1.2.3' } }))
    const found = findProfileManifest(pluginDir)
    assert.equal(found.dir, profileDir)
    assert.equal(found.specifier, FORK_SPEC)
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('resolveUpdateSource reports each source kind and its reason', () => {
  for (const [spec, kind] of [[FORK_SPEC, 'github'], ['^1.6.0', 'npm'], ['link:../dsh-remote', 'local']]) {
    const { root, pluginDir } = makeProfile(spec)
    try {
      const source = resolveUpdateSource(pluginDir)
      assert.equal(source.kind, kind, spec)
      assert.equal(source.specifier, spec)
      assert.equal(source.profileDir, path.dirname(path.dirname(pluginDir)))
    } finally { rmSync(root, { recursive: true, force: true }) }
  }

  const missing = makeProfile(FORK_SPEC, { dep: false })
  try {
    const source = resolveUpdateSource(missing.pluginDir)
    assert.equal(source.kind, 'unknown')
    assert.match(source.reason, /依赖声明/, 'the reason must name what is missing')
  } finally { rmSync(missing.root, { recursive: true, force: true }) }
})

test('resolveUpdateSource fails closed when no profile manifest exists', () => {
  // 仓库自身的 selfDir() 不在 node_modules 下：没有安装上下文，不得猜 npm。
  assert.equal(isInstalledCopy(selfDir()), false)
  const source = resolveUpdateSource(selfDir())
  assert.equal(source.kind, 'unknown')
  assert.ok(source.reason)
})

// ── fork 探测 ────────────────────────────────────────────────────────────

test('fetchGithubLatest pins the ref to an immutable commit and its version', async () => {
  const fetchImpl = githubFetch()
  const result = await fetchGithubLatest({ kind: 'github', owner: '66jiujiu99', repo: 'dsh-remote', ref: SHA }, fetchImpl, 100)
  assert.equal(result.error, undefined)
  assert.equal(result.version, '1.6.3-fork.1')
  assert.equal(result.commit, SHA)
  assert.equal(result.source, 'github')
  assert.equal(result.tarball, githubTarballUrl({ owner: '66jiujiu99', repo: 'dsh-remote' }, SHA))
  // 完整 SHA 已经在 specifier 里：不再请求 GitHub API（未认证 60 次/小时限流
  // 在共享代理出口上实测会 403，把可用更新挡在外面）。
  assert.deepEqual(fetchImpl.calls, [githubRawPackageUrl({ owner: '66jiujiu99', repo: 'dsh-remote' }, SHA)])
})

test('fetchGithubLatest resolves a branch or tag ref through the commit API', async () => {
  for (const ref of ['main', 'feature/proxy', 'v1.6.3']) {
    const fetchImpl = githubFetch()
    const result = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref }, fetchImpl, 100)
    assert.equal(result.commit, SHA)
    assert.equal(fetchImpl.calls[0], githubCommitUrl({ owner: 'o', repo: 'r', ref }))
    assert.match(fetchImpl.calls[0], /\/commits\//)
  }
})

test('fetchGithubLatest asks for HEAD when the specifier carries no ref', async () => {
  const fetchImpl = githubFetch()
  await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: '' }, fetchImpl, 100)
  assert.match(fetchImpl.calls[0], /\/commits\/HEAD$/)
})

test('fetchGithubLatest fails closed on a missing ref, bad sha, or foreign package', async () => {
  const notFound = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: 'gone' }, githubFetch({ commitStatus: 404 }), 100)
  assert.equal(notFound.reason, 'not-found')
  assert.equal(notFound.failClosed, true)

  const badSha = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: 'main' }, githubFetch({ commit: 'not-a-sha' }), 100)
  assert.equal(badSha.reason, 'malformed')
  assert.equal(badSha.failClosed, true)

  const foreign = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: SHA }, githubFetch({ name: 'other-plugin' }), 100)
  assert.equal(foreign.reason, 'malformed')
  assert.equal(foreign.failClosed, true)

  const rawDown = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: SHA }, githubFetch({ rawStatus: 500 }), 100)
  assert.equal(rawDown.reason, 'http')
})

test('fetchGithubLatest reports an unreachable GitHub as a network failure', async () => {
  const result = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: SHA }, async () => { throw new Error('ENOTFOUND') }, 100)
  assert.equal(result.reason, 'network')
  assert.equal(result.failClosed, false, '网络抖动可以重试，不是来源判定失败')
})

// ── 回归：fork 来源时 npm 上更高的版本不得被采用 ─────────────────────────

test('fetchLatestVersion follows the fork and never adopts a higher npm version', async () => {
  const github = githubFetch()
  const calls = []
  const fetchImpl = async (url, options) => {
    calls.push(String(url))
    // 任何对 npm 的请求都会返回一个更高的版本：若实现回退到 npm，用例必红。
    if (String(url).includes('registry.npmjs.org')) return { ok: true, status: 200, json: async () => ({ version: '9.9.9' }) }
    return github(url, options)
  }
  const result = await fetchLatestVersion(100, {
    fetchImpl,
    source: { kind: 'github', owner: '66jiujiu99', repo: 'dsh-remote', ref: SHA },
  })
  assert.equal(result.version, '1.6.3-fork.1')
  assert.equal(result.source, 'github')
  assert.equal(result.commit, SHA)
  assert.ok(!calls.some((url) => url.includes('registry.npmjs.org')), 'fork 来源绝不能碰 npm registry')
  assert.ok(!calls.some((url) => url.includes('api.github.com/repos/flymysql/')), 'fork 来源绝不能探测上游仓库')
})

test('fetchLatestVersion fails closed instead of falling back to npm', async () => {
  let requested = 0
  const fetchImpl = async () => { requested++; throw new Error('offline') }
  const githubDown = await fetchLatestVersion(100, {
    fetchImpl,
    source: { kind: 'github', owner: 'o', repo: 'r', ref: SHA },
  })
  assert.equal(githubDown.version, undefined)
  assert.equal(githubDown.reason, 'network')
  assert.ok(githubDown.error)
  assert.equal(requested, 1, '失败后不得再向 npm 发一次请求')

  const local = await fetchLatestVersion(100, { fetchImpl, source: { kind: 'local', reason: '本地开发安装' } })
  assert.equal(local.failClosed, true)
  assert.equal(local.reason, 'local-source')

  const unknown = await fetchLatestVersion(100, { fetchImpl, source: { kind: 'unknown', reason: '判不出来' } })
  assert.equal(unknown.failClosed, true)
  assert.equal(unknown.reason, 'unknown-source')
  assert.equal(requested, 1, 'fail-closed 分支不得联网')
})

// ── fork 归档安装 ────────────────────────────────────────────────────────

test('applyUpdate installs the fork archive and reports its provenance', async () => {
  const dir = makeInstall()
  try {
    const fetchImpl = githubFetch()
    const result = await applyUpdate('1.6.3-fork.1', {
      dir,
      fetchImpl,
      source: { kind: 'github', owner: '66jiujiu99', repo: 'dsh-remote', ref: SHA },
    })
    assert.equal(result.ok, true)
    assert.equal(result.to, '1.6.3-fork.1')
    assert.equal(result.source, 'github')
    assert.equal(result.commit, SHA)
    assert.match(result.tarballSha256, /^[a-f0-9]{64}$/)
    assert.equal(JSON.parse(readFileSync(path.join(dir, 'package.json'), 'utf8')).version, '1.6.3-fork.1')
    assert.match(readFileSync(path.join(dir, 'lib', 'index.js'), 'utf8'), /NEW INDEX/)
    assert.equal(readFileSync(path.join(dir, '.dsh-remote-updated'), 'utf8'), '1.6.3-fork.1')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('applyUpdate refuses to downgrade a fork install', async () => {
  const dir = makeInstall({ version: '2.0.0' })
  try {
    const fetchImpl = githubFetch()
    await assert.rejects(
      () => applyUpdate('1.6.3-fork.1', { dir, fetchImpl, source: { kind: 'github', owner: 'o', repo: 'r', ref: SHA } }),
      /refusing to downgrade/,
    )
    assert.equal(fetchImpl.calls.length, 0, 'downgrade must be rejected before any request')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('applyUpdate rejects a fork archive whose root does not carry the resolved commit', async () => {
  const dir = makeInstall()
  const before = readFileSync(path.join(dir, 'lib', 'index.js'), 'utf8')
  try {
    // 归档根目录是另一个 SHA：内容无法绑定回解析出的提交。
    const tarball = makeTarball({
      'lib/index.js': NEW_INDEX,
      'package.json': JSON.stringify({ name: 'dsh-remote', version: '1.6.3-fork.1' }),
    }, 'dsh-remote-' + 'b'.repeat(40))
    await assert.rejects(
      () => applyUpdate('1.6.3-fork.1', { dir, fetchImpl: githubFetch({ tarball }), source: { kind: 'github', owner: 'o', repo: 'r', ref: SHA } }),
      /does not carry commit/,
    )
    assert.equal(readFileSync(path.join(dir, 'lib', 'index.js'), 'utf8'), before, '失败不得动现场')
    assert.equal(existsSync(path.join(dir, '.dsh-remote-updated')), false)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('applyUpdate rejects a fork archive whose package version is not the requested one', async () => {
  const dir = makeInstall()
  try {
    // 探测说 1.6.3-fork.1，但归档里的 package.json 是别的版本。
    const tarball = makeTarball({
      'lib/index.js': NEW_INDEX,
      'package.json': JSON.stringify({ name: 'dsh-remote', version: '9.9.9' }),
    }, `dsh-remote-${SHA}`)
    await assert.rejects(
      () => applyUpdate('1.6.3-fork.1', { dir, fetchImpl: githubFetch({ tarball }), source: { kind: 'github', owner: 'o', repo: 'r', ref: SHA } }),
      /tarball version mismatch/,
    )
    assert.notEqual(JSON.parse(readFileSync(path.join(dir, 'package.json'), 'utf8')).version, '9.9.9')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('applyUpdate refuses an undetermined source instead of installing npm upstream', async () => {
  const dir = makeInstall()
  try {
    let requested = 0
    await assert.rejects(
      () => applyUpdate('1.6.3-fork.1', { dir, fetchImpl: async () => { requested++; return { ok: true, status: 200 } }, source: { kind: 'unknown', reason: 'profile 里没有依赖声明' } }),
      /refusing to self-update/,
    )
    assert.equal(requested, 0)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('applyUpdate still installs an npm-source tarball offline', async () => {
  // 保留的老路径：自愈/离线修复用本地 tarball，不需要来源判定。
  const dir = makeInstall()
  try {
    const tarballPath = path.join(dir, '..', `offline-${process.pid}.tgz`)
    writeFileSync(tarballPath, makeTarball({
      'lib/index.js': NEW_INDEX,
      'package.json': JSON.stringify({ name: 'dsh-remote', version: '1.6.3-fork.1' }),
    }))
    try {
      const result = await applyUpdate('1.6.3-fork.1', { dir, tarballPath })
      assert.equal(result.ok, true)
      assert.equal(result.source, undefined, '离线 tarball 没有来源证据可报')
      // 新归档不再带 lib/client.js：旧文件必须被清掉，否则安装树与版本号不符。
      assert.deepEqual(result.removed, ['lib/client.js'])
      assert.equal(existsSync(path.join(dir, 'lib', 'client.js')), false)
    } finally { rmSync(tarballPath, { force: true }) }
  } finally { rmSync(dir, { recursive: true, force: true }) }
})
