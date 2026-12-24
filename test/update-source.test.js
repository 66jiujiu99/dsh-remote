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
  githubInfoRefsUrl,
  githubRawPackageUrl,
  githubTarballUrl,
  gtVersion,
  isNpmRange,
  parseInstallSpec,
  parseRefAdvertisement,
  resolveRefFromAdvertisement,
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

// ── git smart HTTP 引用广告（pkt-line）夹具 ───────────────────────────────
//
// 为什么要有这些夹具：分支/标签解析走 `info/refs?service=git-upload-pack`
// （免认证、不消耗 API 配额），响应是 git 的 pkt-line 广告而不是 JSON。
// 解析错了就会拿错 SHA 去下载（或干脆用不了），所以格式在这里逐项钉死。

/** 一帧 pkt-line：4 位十六进制长度（含这 4 字节）+ 数据。 */
function pktLine(payload) {
  const body = Buffer.from(payload, 'latin1')
  return Buffer.concat([Buffer.from((body.length + 4).toString(16).padStart(4, '0'), 'latin1'), body])
}
const FLUSH_PKT = Buffer.from('0000', 'latin1')

/**
 * 真实形状的广告：`# service=git-upload-pack` 头 + flush + HEAD（首行带
 * `\0` 分隔的能力列表与 symref）+ 引用行 + 结尾 flush。
 * @param {{head?:string, symref?:string, refs?:object, peeled?:object}} [opts]
 */
function advertisementFor({ head = SHA, symref = 'main', refs = {}, peeled = {} } = {}) {
  const parts = [pktLine('# service=git-upload-pack\n'), FLUSH_PKT]
  parts.push(pktLine(`${head} HEAD\u0000multi_ack thin-pack side-band symref=HEAD:refs/heads/${symref}\n`))
  for (const [name, oid] of Object.entries(refs)) parts.push(pktLine(`${oid} ${name}\n`))
  for (const [name, oid] of Object.entries(peeled)) parts.push(pktLine(`${oid} ${name}^{}\n`))
  parts.push(FLUSH_PKT)
  return Buffer.concat(parts)
}

/** 一个 fork 归档 + 对应的 GitHub 假响应（info/refs 广告 → raw package.json → codeload）。 */
function githubFetch({ version = '1.6.3-fork.1', commit = SHA, name = 'dsh-remote', tarball, commitStatus = 200, rawStatus = 200, infoRefsStatus = 200, advertisement } = {}) {
  const calls = []
  const archive = tarball || makeTarball({
    'lib/index.js': NEW_INDEX,
    'lib/client.js': NEW_CLIENT,
    'package.json': JSON.stringify({ name: 'dsh-remote', version }),
  }, `dsh-remote-${commit}`)
  const advert = advertisement || advertisementFor({ head: commit, refs: { 'refs/heads/main': commit, 'refs/heads/feature/proxy': commit }, peeled: {} })
  const impl = async (url) => {
    calls.push(String(url))
    if (String(url).includes('/info/refs')) {
      return {
        ok: infoRefsStatus >= 200 && infoRefsStatus < 300,
        status: infoRefsStatus,
        arrayBuffer: async () => advert,
      }
    }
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

// ── git 引用广告：pkt-line 解析 ──────────────────────────────────────────

test('parseRefAdvertisement reads refs after the first flush and keeps HEAD + symref', () => {
  const tagObject = 'b'.repeat(40)
  const advertisement = advertisementFor({
    head: SHA,
    symref: 'main',
    refs: { 'refs/heads/main': SHA, 'refs/tags/v1.6.3': tagObject },
    peeled: { 'refs/tags/v1.6.3': 'c'.repeat(40) },
  })
  const parsed = parseRefAdvertisement(advertisement)
  // 首个 flush 之后才是引用行：服务头不能被当成唯一内容。
  assert.equal(parsed.head, SHA)
  assert.equal(parsed.symref, 'refs/heads/main')
  assert.equal(parsed.refs.get('refs/heads/main'), SHA)
  assert.equal(parsed.refs.get('refs/tags/v1.6.3'), tagObject)
  // 附注标签的剥离行单独存，供解析时优先使用。
  assert.equal(parsed.peeled.get('refs/tags/v1.6.3'), 'c'.repeat(40))
  // 首行 \0 后面的能力列表不能污染 refname。
  assert.equal([...parsed.refs.keys()].some((name) => name.includes('\u0000')), false)
})

test('parseRefAdvertisement rejects empty, truncated and malformed advertisements', () => {
  assert.throws(() => parseRefAdvertisement(Buffer.alloc(0)), /no refs/, '空响应不能当成"没有更新"')
  assert.throws(() => parseRefAdvertisement(Buffer.concat([pktLine('# service=git-upload-pack\n'), FLUSH_PKT])), /no refs/)
  assert.throws(() => parseRefAdvertisement(advertisementFor().subarray(0, 60)), /truncated|length/)
  assert.throws(() => parseRefAdvertisement(Buffer.from('zzzz', 'latin1')), /invalid pkt-line/)
  assert.throws(() => parseRefAdvertisement(Buffer.from('001a', 'latin1')), /truncated/)
})

test('resolveRefFromAdvertisement prefers heads, peels annotated tags and accepts full refs', () => {
  const tagObject = 'b'.repeat(40)
  const peeledCommit = 'c'.repeat(40)
  const advertisement = parseRefAdvertisement(advertisementFor({
    head: SHA,
    symref: 'main',
    refs: { 'refs/heads/main': SHA, 'refs/heads/release': 'd'.repeat(40), 'refs/tags/v2.0.0': 'e'.repeat(40), 'refs/tags/v1.6.3': tagObject },
    peeled: { 'refs/tags/v1.6.3': peeledCommit },
  }))
  assert.deepEqual(resolveRefFromAdvertisement(advertisement, 'main'), { commit: SHA, matchedRef: 'refs/heads/main' })
  assert.deepEqual(resolveRefFromAdvertisement(advertisement, 'release'), { commit: 'd'.repeat(40), matchedRef: 'refs/heads/release' })
  assert.deepEqual(resolveRefFromAdvertisement(advertisement, 'refs/heads/main'), { commit: SHA, matchedRef: 'refs/heads/main' })
  // 轻量标签：没有 ^{} 行，直接用标签指向的提交。
  assert.deepEqual(resolveRefFromAdvertisement(advertisement, 'v2.0.0'), { commit: 'e'.repeat(40), matchedRef: 'refs/tags/v2.0.0' })
  // 附注标签：用剥离后的提交，而不是标签对象 SHA。
  assert.deepEqual(resolveRefFromAdvertisement(advertisement, 'v1.6.3'), { commit: peeledCommit, matchedRef: 'refs/tags/v1.6.3' })
  // 空 ref：走 HEAD 的 symref。
  assert.deepEqual(resolveRefFromAdvertisement(advertisement, ''), { commit: SHA, matchedRef: 'refs/heads/main' })
  // 短 SHA：唯一前缀命中。
  assert.equal(resolveRefFromAdvertisement(advertisement, SHA.slice(0, 8)).commit, SHA)
  // 找不到/null 必须空手而归，不能猜一个提交。
  assert.equal(resolveRefFromAdvertisement(advertisement, 'gone'), null)
})

// ── fork 探测：分支走 info/refs，API 只当兜底 ────────────────────────────

test('fetchGithubLatest resolves a branch through the git ref advertisement, not the REST API', async () => {
  for (const ref of ['main', 'feature/proxy']) {
    const fetchImpl = githubFetch()
    const result = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref }, fetchImpl, 100)
    assert.equal(result.error, undefined)
    assert.equal(result.commit, SHA)
    assert.equal(result.commitSource, 'info-refs')
    assert.equal(fetchImpl.calls[0], githubInfoRefsUrl({ owner: 'o', repo: 'r' }))
    // 未认证 API 60 次/小时、共享出口实测 403：分支解析绝不能依赖它。
    assert.ok(!fetchImpl.calls.some((url) => url.includes('api.github.com')), '分支解析不得消耗 GitHub API 配额')
  }
})

test('fetchGithubLatest uses the default branch when the specifier carries no ref', async () => {
  const fetchImpl = githubFetch()
  const result = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: '' }, fetchImpl, 100)
  assert.equal(result.commit, SHA)
  assert.equal(fetchImpl.calls[0], githubInfoRefsUrl({ owner: 'o', repo: 'r' }))
  assert.ok(!fetchImpl.calls.some((url) => url.includes('api.github.com')))
})

test('fetchGithubLatest falls back to the REST API only when the advertisement is unusable', async () => {
  const fetchImpl = githubFetch({ infoRefsStatus: 500 })
  const result = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: 'main' }, fetchImpl, 100)
  assert.equal(result.commit, SHA)
  assert.equal(result.commitSource, 'api')
  assert.equal(fetchImpl.calls[0], githubInfoRefsUrl({ owner: 'o', repo: 'r' }))
  assert.equal(fetchImpl.calls[1], githubCommitUrl({ owner: 'o', repo: 'r', ref: 'main' }))
})

test('fetchGithubLatest fails closed on a missing ref, bad sha, or foreign package', async () => {
  // 广告是权威的：里面没有这个引用就是 not-found，且不再用 API 猜（省配额）。
  const missing = githubFetch({ advertisement: advertisementFor({ refs: { 'refs/heads/main': SHA } }) })
  const notFound = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: 'gone' }, missing, 100)
  assert.equal(notFound.reason, 'not-found')
  assert.equal(notFound.failClosed, true)
  assert.equal(missing.calls.length, 1, 'not-found 不该再消耗 API 配额')

  // 广告不可用（HTTP 500）才回退；API 回执不是 SHA → 仍判失败（不会被当成版本）。
  const badSha = await fetchGithubLatest({ kind: 'github', owner: 'o', repo: 'r', ref: 'main' }, githubFetch({ infoRefsStatus: 500, commit: 'not-a-sha' }), 100)
  assert.equal(badSha.reason, 'http', '主路径失败原因优先展示')
  assert.equal(badSha.apiReason, 'malformed', 'API 回退拿到非 SHA 回执必须被判畸形')
  assert.match(badSha.error, /没有可用的提交 SHA/)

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

test('an unusable branch lookup still fails closed: API fallback, then never npm', async () => {
  const calls = []
  const fetchImpl = async (url) => {
    calls.push(String(url))
    if (String(url).includes('/info/refs')) return { ok: false, status: 500 }
    if (String(url).includes('api.github.com')) return { ok: false, status: 403, json: async () => ({}) }
    if (String(url).includes('registry.npmjs.org')) return { ok: true, status: 200, json: async () => ({ version: '9.9.9' }) }
    return { ok: false, status: 500 }
  }
  const result = await fetchLatestVersion(100, { fetchImpl, source: { kind: 'github', owner: 'o', repo: 'r', ref: 'main' } })
  assert.equal(result.version, undefined)
  assert.equal(result.failClosed, false, '可重试的传输/限流失败不是"来源判不出来"')
  assert.match(result.error, /403/, 'API 回退的真实原因必须出现在状态里')
  assert.ok(calls.some((url) => url.includes('/info/refs')), '主路径必须是 info/refs')
  assert.ok(!calls.some((url) => url.includes('registry.npmjs.org')), 'info/refs 失败也绝不回退 npm')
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

// ── GitHub 源码归档：pax `g` 全局头与不含 node_modules 的依赖保护 ─────────────

function typedTarHeader(name, size, type) {
  const h = tarHeader(name, size)
  h.write(type, 156, 1, 'ascii')
  h.fill(' ', 148, 156)
  let sum = 0
  for (const b of h) sum += b
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
  return h
}

function makeGitArchiveLikeTarball(files, commit, { includeGlobalPax = true } = {}) {
  const chunks = []
  if (includeGlobalPax) {
    const gData = Buffer.from(`52 comment=${commit}\n`, 'ascii')
    chunks.push(typedTarHeader('pax_global_header', gData.length, 'g'), gData)
    const pad = Math.ceil(gData.length / 512) * 512 - gData.length
    if (pad) chunks.push(Buffer.alloc(pad))
  }
  for (const [rel, content] of Object.entries(files)) {
    const data = Buffer.from(content)
    chunks.push(tarHeader(`dsh-remote-${commit}/${rel}`, data.length), data)
    const pad = Math.ceil(data.length / 512) * 512 - data.length
    if (pad) chunks.push(Buffer.alloc(pad))
  }
  chunks.push(Buffer.alloc(1024))
  return gzipSync(Buffer.concat(chunks))
}

test('applyUpdate installs a git-archive style GitHub tarball with a g header, keeping installed node_modules', async () => {
  const deps = { dependencies: { ssh2: '^1.16.0' }, bundleDependencies: ['ssh2'] }
  const dir = makeInstall({ version: '2.1.2' })
  mkdirSync(path.join(dir, 'node_modules', 'ssh2'), { recursive: true })
  writeFileSync(path.join(dir, 'node_modules', 'ssh2', 'package.json'), JSON.stringify({ name: 'ssh2', version: '1.16.0' }))
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'dsh-remote', version: '2.1.2', ...deps }))
  try {
    const tarball = makeGitArchiveLikeTarball({
      'lib/index.js': NEW_INDEX,
      'package.json': JSON.stringify({ name: 'dsh-remote', version: '2.1.3-fork.1', ...deps }),
    }, SHA)
    const result = await applyUpdate('2.1.3-fork.1', {
      dir,
      fetchImpl: githubFetch({ version: '2.1.3-fork.1', tarball }),
      source: { kind: 'github', owner: 'o', repo: 'r', ref: SHA },
    })
    assert.equal(result.ok, true)
    assert.equal(result.source, 'github')
    assert.equal(result.commit, SHA)
    assert.match(readFileSync(path.join(dir, 'lib', 'index.js'), 'utf8'), /NEW INDEX/)
    assert.equal(JSON.parse(readFileSync(path.join(dir, 'package.json'), 'utf8')).version, '2.1.3-fork.1')
    assert.equal(
      JSON.parse(readFileSync(path.join(dir, 'node_modules', 'ssh2', 'package.json'), 'utf8')).version,
      '1.16.0',
      'GitHub source archive does not carry node_modules, so installed ssh2 is kept',
    )
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('applyUpdate refuses a GitHub source tarball whose dependency ranges changed', async () => {
  const dir = makeInstall({ version: '2.1.2' })
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify({
    name: 'dsh-remote', version: '2.1.2', dependencies: { 'iconv-lite': '^0.7.3' },
  }))
  try {
    const tarball = makeGitArchiveLikeTarball({
      'lib/index.js': NEW_INDEX,
      'package.json': JSON.stringify({
        name: 'dsh-remote', version: '2.1.3-fork.1', dependencies: { 'iconv-lite': '^0.8.0' },
      }),
    }, SHA)
    await assert.rejects(
      () => applyUpdate('2.1.3-fork.1', {
        dir,
        fetchImpl: githubFetch({ version: '2.1.3-fork.1', tarball }),
        source: { kind: 'github', owner: 'o', repo: 'r', ref: SHA },
      }),
      /dependency change requires reinstall/,
    )
    assert.equal(JSON.parse(readFileSync(path.join(dir, 'package.json'), 'utf8')).version, '2.1.2')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})
