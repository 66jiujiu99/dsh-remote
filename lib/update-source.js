// dsh-remote — 自更新来源解析。
//
// 为什么单独成文件（也是本文件存在的全部理由）：
//   旧实现把来源写死成 npm 上的 `dsh-remote`（见 update.js 历史里的
//   NPM_PACKAGE / REPO 常量）。但本仓库是用户 fork，安装方式是 profile
//   `package.json` 里的 `github:66jiujiu99/dsh-remote#<sha>`（pnpm 解析成
//   codeload tarball）。写死 npm 的直接后果：`1.6.2 > 1.6.0-fork.1` 恒成立，
//   自更新于是拿**上游**的 lib/* 覆盖 fork —— 代理语义（SOCKS5/HTTP）被降级成
//   "只有 SSH 跳板机"，设置页选项消失，机器记录里的 `proxy: {type:'http'}`
//   被当成 SSH 跳板去拨，最终连不上机器。
//
// 因此来源必须从"它到底是怎么被装进来的"推断，而不是猜：
//   1. 向上找最近的 profile `package.json`（`node_modules/dsh-remote` 的两级
//      之上；`node_modules` 目录自身永远不算 profile）；
//   2. 读 `dependencies['dsh-remote']` 的 specifier：
//      • `github:owner/repo#ref` / `git+https://github.com/owner/repo#ref`
//        → fork 源，按该 ref 解析提交，再从 codeload 下载同一个 SHA 的归档；
//      • 普通 semver 范围 / dist-tag → 才走 npm registry 那条老路；
//      • `link:` / `file:` / 本地路径 → 本地开发安装，维持"不支持自动更新"；
//      • 缺失 / 读不到 / 畸形 → **不更新**（fail-closed），绝不回退到 npm。
//
// 信任根（GitHub 不像 npm 那样提供 dist.integrity SRI，必须显式说明）：
//   • 提交 SHA 必须是完整的 40 位十六进制：
//       ① specifier 自带完整 SHA → 直接采用（不可变引用，不发 ref 请求）；
//       ② 分支/标签 → 读 `info/refs?service=git-upload-pack` 的 git 引用广告
//          （git smart HTTP，公开仓库**免认证、不消耗 API 配额**），从中解析
//          pkt-line 得到 `<oid> refs/heads/<branch>`；
//       ③ 广告不可用（HTTP 错误 / 畸形 / 传输失败）才回退 GitHub REST API；
//         未认证 API 60 次/小时、按出口 IP 计，实测共享代理出口直接 403，
//         所以它只能当兜底，不能当主路径。
//     下载用的 URL 只由该 SHA 组成，不使用 `latest` 之类可变引用；
//   • tarball 由 codeload 按**同一个不可变 SHA** 生成
//     （https://codeload.github.com/<owner>/<repo>/tar.gz/<sha>）；
//   • 解包后要求归档根目录名以 `-<sha>` 结尾（GitHub 归档命名 `<repo>-<sha>`），
//     把下载到的字节绑定回第 1 步的 SHA；
//   • 解包出的 `package.json` 版本必须与 API/raw 读到的版本完全一致，否则中止
//     （applyUpdate 里还有一道 targetVersion 校验）。
//   • 下载字节数上限 CAP（32MiB，见 update.js）与路径越界检查不变。
//   即：信任根 = GitHub API + codeload 的 TLS 传输与 SHA 不可变性。若 GitHub
//   将来提供归档 digest，应在此处升级为哈希校验，而不是静默跳过。

import { existsSync, readFileSync } from 'node:fs'
import { basename as pathBasename, dirname as pathDirname, join as pathJoin, resolve as pathResolve } from 'node:path'

const API = 'https://api.github.com'
const RAW = 'https://raw.githubusercontent.com'
const CODELOAD = 'https://codeload.github.com'

/** 本包名；profile 的 dependencies 里按这个名字找安装来源。 */
export const SELF_PACKAGE = 'dsh-remote'

const SHA = /^[0-9a-f]{40}$/i
const NAME_PART = /^[A-Za-z0-9_.-]+$/
const REF_PART = /^[A-Za-z0-9][A-Za-z0-9_.\/-]*$/

// ── 版本号（semver，含 prerelease）────────────────────────────────────────
//
// 为什么不能用旧的"按点拆 parseInt"：fork 版本形如 `1.6.3-fork.1`，而 npm 上是
// `1.6.2`。按 semver，`1.6.3-fork.1 > 1.6.2`（先比主版本），但 `1.6.0-fork.1`
// 必须小于 `1.6.0`（prerelease 低于同版本正式版）；纯数字比较会把这两条都判错，
// 于是要么漏更新，要么降级。

const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/

/**
 * 解析严格 semver（允许 prerelease / build 元数据）。
 * @param {unknown} version
 * @returns {{major:number,minor:number,patch:number,prerelease:string[]}|null} 无法解析时为 null。
 */
export function parseSemver(version) {
  const match = SEMVER.exec(String(version ?? '').trim())
  if (!match) return null
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ? match[4].split('.') : [],
  }
}

/** 该字符串是否是合法 semver（fork 版本号也走得通）。 */
export const isVersion = (value) => parseSemver(value) !== null

/** 旧实现（只剩"非 semver 时别静默返回 false"这一用途）的按点比较。 */
function legacyCompare(a, b) {
  const pa = String(a || '').split('.').map((n) => parseInt(n, 10) || 0)
  const pb = String(b || '').split('.').map((n) => parseInt(n, 10) || 0)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const da = pa[i] || 0
    const db = pb[i] || 0
    if (da !== db) return da > db ? 1 : -1
  }
  return 0
}

/** semver prerelease 标识符比较：数字小于字母，数字按数值比较。 */
function comparePrereleaseId(a, b) {
  const an = /^\d+$/.test(a)
  const bn = /^\d+$/.test(b)
  if (an && bn) return Math.sign(Number(a) - Number(b))
  if (an) return -1
  if (bn) return 1
  return a === b ? 0 : a < b ? -1 : 1
}

/**
 * semver 比较：a > b → 1，a < b → 0 以下，相等 → 0。
 * 任一侧不是严格 semver 时退化为旧的按点数字比较（保持历史行为，不静默判等）。
 * @returns {number} -1 | 0 | 1
 */
export function compareVersions(a, b) {
  const pa = parseSemver(a)
  const pb = parseSemver(b)
  if (!pa || !pb) return legacyCompare(a, b)
  for (const key of ['major', 'minor', 'patch']) {
    if (pa[key] !== pb[key]) return pa[key] < pb[key] ? -1 : 1
  }
  const ar = pa.prerelease
  const br = pb.prerelease
  if (!ar.length && !br.length) return 0
  // 同版本号下 prerelease 低于正式版（1.6.0-fork.1 < 1.6.0）。
  if (!ar.length) return 1
  if (!br.length) return -1
  for (let i = 0; i < Math.max(ar.length, br.length); i++) {
    if (ar[i] === undefined) return -1
    if (br[i] === undefined) return 1
    const order = comparePrereleaseId(ar[i], br[i])
    if (order) return order
  }
  return 0
}

/** Compare dotted versions; returns true when a > b. */
export const gtVersion = (a, b) => compareVersions(a, b) > 0

// ── specifier 解析 ────────────────────────────────────────────────────────

const GITHUB_SHORTHAND = /^github:([^/#\s]+)\/([^/#\s]+?)(?:\.git)?(?:#(.*))?$/i
const GITHUB_URL = /^(?:git\+https?:\/\/github\.com|git\+ssh:\/\/git@github\.com|git:\/\/github\.com|https?:\/\/github\.com)\/([^/#\s]+)\/([^/#\s]+?)(?:\.git)?(?:\/(?:tree|commit)\/[^#\s]+)?(?:#(.*))?$/i
const LOCAL_SPEC = /^(?:link|file|workspace|portal|patch):/i
const LOCAL_PATH = /^(?:\.{1,2}[\\/]|[\\/]|~[\\/]|[A-Za-z]:[\\/])/

const VERSION_PART = '(?:0|[1-9]\\d*|[xX*])'
const VERSION_TOKEN = `v?${VERSION_PART}(?:\\.${VERSION_PART}){0,2}(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?`
const RANGE_ATOM = new RegExp(`^(?:[~^]|>=|<=|>|<|=)?\\s*${VERSION_TOKEN}$`)
const DIST_TAGS = new Set(['*', 'x', 'X', 'latest', 'next', 'beta', 'rc'])

/**
 * 是否是普通 semver 范围（npm registry 那条老路的唯一入口）。
 * 只认可判定的写法；其余一律交给 parseInstallSpec 判为 unknown 并 fail-closed。
 * @param {string} specifier
 */
export function isNpmRange(specifier) {
  const value = String(specifier ?? '').trim()
  if (!value) return false
  if (DIST_TAGS.has(value)) return true
  return value.split('||').every((clause) => {
    const atoms = clause.trim().split(/\s+/).filter(Boolean)
    return atoms.length > 0 && atoms.every((atom) => RANGE_ATOM.test(atom))
  })
}

/**
 * 把 profile 里的 `dependencies['dsh-remote']` specifier 分类。
 *
 * 返回的 `kind` 就是全部语义来源：
 *   • `github`  — fork 源，带 owner/repo/ref；
 *   • `npm`     — semver 范围，走 registry；
 *   • `local`   — link:/file:/本地路径，本地开发安装，不支持自动更新；
 *   • `unknown` — 判不出来，调用方必须 fail-closed（不更新）。
 *
 * @param {unknown} specifier - profile package.json 里的原始声明。
 * @returns {{kind:string, specifier?:string, owner?:string, repo?:string, ref?:string, reason?:string}}
 */
export function parseInstallSpec(specifier) {
  const value = typeof specifier === 'string' ? specifier.trim() : ''
  if (!value) return { kind: 'unknown', reason: 'profile 里没有 dsh-remote 的依赖声明，无法判断安装来源' }

  const github = GITHUB_SHORTHAND.exec(value) || GITHUB_URL.exec(value)
  if (github) {
    const owner = github[1]
    const repo = github[2].replace(/\.git$/i, '')
    const ref = (github[3] || '').trim()
    if (!NAME_PART.test(owner) || !NAME_PART.test(repo) || /^\.+$/.test(owner) || /^\.+$/.test(repo)) {
      return { kind: 'unknown', specifier: value, reason: `无法解析 GitHub 仓库坐标：${value}` }
    }
    if (ref && (!REF_PART.test(ref) || ref.includes('..'))) {
      return { kind: 'unknown', specifier: value, reason: `无法解析 GitHub 引用（ref）：${value}` }
    }
    // 不带 ref 时探测默认分支；带 ref（commit/branch/tag）时探测该引用本身。
    return { kind: 'github', specifier: value, owner, repo, ref }
  }

  if (LOCAL_SPEC.test(value) || LOCAL_PATH.test(value)) {
    return {
      kind: 'local',
      specifier: value,
      reason: '本地开发安装（link:/file:/路径），自动更新会覆盖源码仓库，因此不提供自更新',
    }
  }

  if (isNpmRange(value)) return { kind: 'npm', specifier: value }

  return { kind: 'unknown', specifier: value, reason: `无法识别的依赖声明：${value}` }
}

// ── 安装上下文：最近的可作为 profile 的 package.json ────────────────────────

/**
 * 从安装目录向上找"最近的 profile package.json"。
 *
 * 关键约束（实测踩过）：`node_modules` 自身**不是** profile —— profile 是它的
 * 父目录。若把 `node_modules` 当成 profile，就会读到某个依赖自己的 manifest，
 * 跟着错误的来源去更新。
 *
 * @param {string} startDir - 插件安装目录（通常是 `.../node_modules/dsh-remote`）。
 * @returns {{dir:string, path:string, specifier:string|null, pkg:object}|null}
 */
export function findProfileManifest(startDir) {
  let dir = String(startDir || '')
  if (!dir) return null
  try {
    dir = pathResolve(dir)
  } catch {
    return null
  }
  for (let depth = 0; depth < 12; depth++) {
    const parent = pathDirname(dir)
    if (!parent || parent === dir) return null
    dir = parent
    // `node_modules` 自身永远不是 profile（它是 profile 的子目录），跳过它继续向上。
    if (pathBasename(dir).toLowerCase() === 'node_modules') continue
    const manifestPath = pathJoin(dir, 'package.json')
    let raw
    try {
      if (!existsSync(manifestPath)) continue
      raw = readFileSync(manifestPath, 'utf8')
    } catch {
      continue
    }
    let pkg
    try {
      pkg = JSON.parse(raw)
    } catch {
      continue
    }
    if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) continue
    // 本包自己的 manifest 不是安装上下文（正常情况下它是 startDir 自身，不会走到这里）。
    if (pkg.name === SELF_PACKAGE) continue
    const deps = pkg.dependencies && typeof pkg.dependencies === 'object' ? pkg.dependencies : {}
    const devDeps = pkg.devDependencies && typeof pkg.devDependencies === 'object' ? pkg.devDependencies : {}
    // 一个 profile 至少声明了依赖；纯 package.json（例如某个 package 的元数据）
    // 不能当作安装来源。
    if (!Object.keys(deps).length && !Object.keys(devDeps).length) continue
    const specifier = deps[SELF_PACKAGE] ?? devDeps[SELF_PACKAGE] ?? null
    return { dir, path: manifestPath, specifier, pkg }
  }
  return null
}

/** 解析"本插件是从哪里装的"，供状态展示与更新判断共用。 */
export function resolveUpdateSource(installDir) {
  const manifest = findProfileManifest(installDir)
  if (!manifest) {
    return {
      kind: 'unknown',
      reason: '未能找到安装本插件的 profile package.json，无法判断安装来源，已按保守策略跳过自更新',
    }
  }
  const parsed = parseInstallSpec(manifest.specifier)
  return {
    ...parsed,
    specifier: manifest.specifier ?? undefined,
    profileDir: manifest.dir,
    profileManifest: manifest.path,
  }
}

// ── GitHub fork 源：探测 + 归档地址 ────────────────────────────────────────

/** 默认分支头在 API 里的写法（GitHub 会把 HEAD 解析成默认分支）。 */
const REF_HEAD = 'HEAD'

const encodeRef = (ref) => String(ref || '')
  .split('/')
  .map((segment) => encodeURIComponent(segment))
  .join('/')

/** 提交查询地址（ref → 不可变 SHA）。 */
export function githubCommitUrl(source) {
  return `${API}/repos/${source.owner}/${source.repo}/commits/${source.ref ? encodeRef(source.ref) : REF_HEAD}`
}

/** 该提交下的 package.json（raw，走同一提交 SHA）。 */
export function githubRawPackageUrl(source, commit) {
  return `${RAW}/${source.owner}/${source.repo}/${commit}/package.json`
}

/** 该提交的 codeload 归档；SHA 不可变，内容的唯一变量就是提交内容。 */
export function githubTarballUrl(source, commit) {
  return `${CODELOAD}/${source.owner}/${source.repo}/tar.gz/${commit}`
}

/** 归档根目录名的期望后缀（GitHub 归档命名 `<repo>-<sha>`）。 */
export function githubArchiveSuffix(commit) {
  return '-' + String(commit).toLowerCase()
}

/**
 * git smart HTTP 的引用广告地址（`info/refs`，upload-pack 服务）。
 *
 * ★ 为什么分支/标签解析**不走** GitHub REST API：未认证 API 配额只有 60 次/
 *   小时，且按出口 IP 计。实测本机经共享代理出口时 `commits/{ref}` 直接返回
 *   **403 限流**，于是"跟随 fork 的 main 分支"完全不可用（fail-closed 保住了
 *   安全，但功能没了）。而公开仓库的 `info/refs?service=git-upload-pack` 是
 *   git 自己克隆/拉取时必然要读的广告，**免认证、不消耗 API 配额**，持久
 *   可用；广告里的 `<oid> refs/heads/<branch>` 就是我们要的提交 SHA。
 *
 * @param {{owner:string, repo:string}} source
 */
export function githubInfoRefsUrl(source) {
  return `https://github.com/${source.owner}/${source.repo}/info/refs?service=git-upload-pack`
}

const PKT_LENGTH = /^[0-9a-fA-F]{4}$/

/**
 * 解析 git pkt-line 格式的引用广告（`# service=…` 头 + flush + 引用行）。
 *
 * pkt-line 每帧 = 4 位十六进制长度（含这 4 字节）+ 数据；`0000` 是 flush-pkt。
 * 广告里第一个 flush 在 `# service=git-upload-pack` 之后，**必须继续往后读**，
 * 首个 flush 之后才是引用行。附注标签会额外给出 `<tag>^{}` 剥离行（指向标签
 * 实际指向的提交），调用方应优先用剥离行。
 *
 * 任何结构损坏（长度字段非法、帧被截断、空响应）都抛错：调用方据此判
 * "解析不出来"（fail-closed），而不是猜一个 SHA 去下载。
 *
 * @param {Buffer|string} input - 广告字节（string 按 latin1 解释：1 字节 = 1 字符）。
 * @returns {{head:string, symref:string, refs:Map<string,string>, peeled:Map<string,string>}}
 */
export function parseRefAdvertisement(input) {
  const text = Buffer.isBuffer(input) ? input.toString('latin1') : String(input ?? '')
  const refs = new Map()
  const peeled = new Map()
  let head = ''
  let symref = ''
  let off = 0
  while (off < text.length) {
    if (off + 4 > text.length) throw new Error('git advertisement ends inside a pkt-line length')
    const header = text.slice(off, off + 4)
    if (!PKT_LENGTH.test(header)) throw new Error(`invalid pkt-line length header ${JSON.stringify(header)}`)
    const length = parseInt(header, 16)
    off += 4
    if (length === 0) continue
    if (length < 4) throw new Error(`invalid pkt-line length ${length}`)
    const end = off + (length - 4)
    if (end > text.length) throw new Error('git advertisement is truncated')
    const payload = text.slice(off, end)
    off = end
    if (payload.startsWith('#')) continue // "# service=git-upload-pack\n"
    const line = payload.replace(/\n$/, '')
    if (!line) continue
    const nul = line.indexOf('\u0000')
    const body = nul >= 0 ? line.slice(0, nul) : line
    const caps = nul >= 0 ? line.slice(nul + 1) : ''
    for (const cap of caps.split(' ')) {
      if (cap.startsWith('symref=HEAD:')) symref = cap.slice('symref=HEAD:'.length)
    }
    const space = body.indexOf(' ')
    if (space <= 0) continue
    const oid = body.slice(0, space).toLowerCase()
    const name = body.slice(space + 1)
    if (!SHA.test(oid)) continue
    if (name === 'HEAD') { head = oid; continue }
    if (name.endsWith('^{}')) peeled.set(name.slice(0, -3), oid)
    else refs.set(name, oid)
  }
  // 只有 flush/服务头、没有任何引用行的"广告"同样是坏数据（GitHub 正常至少
  // 有一个 HEAD）。空响应在此直接判错，避免上层把 undefined 当"没有更新"。
  if (!refs.size && !head) throw new Error('git advertisement carries no refs')
  return { head, symref, refs, peeled }
}

/**
 * 在引用广告里把 `ref`（分支名 / 标签名 / refs/… 全名 / 短 SHA）解析成提交 SHA。
 * @param {{head:string, symref:string, refs:Map<string,string>, peeled:Map<string,string>}} advertisement
 * @param {string} ref - specifier 里的引用；空表示默认分支。
 * @returns {{commit:string, matchedRef:string}|null} 找不到时返回 null（不做猜测）。
 */
export function resolveRefFromAdvertisement(advertisement, ref) {
  const wanted = String(ref || '').trim()
  const { head, symref, refs, peeled } = advertisement
  const pick = (name) => peeled.get(name) ?? refs.get(name) ?? ''
  if (!wanted) {
    // 空 ref：优先用 HEAD 的 symref 指向的分支，再退回 HEAD 本身。
    const branch = symref || ''
    const commit = (branch && refs.get(branch)) || head
    return commit ? { commit, matchedRef: branch || 'HEAD' } : null
  }
  if (SHA.test(wanted)) return { commit: wanted.toLowerCase(), matchedRef: 'pinned-sha' }
  const names = wanted.startsWith('refs/')
    ? [wanted]
    : [`refs/heads/${wanted}`, `refs/tags/${wanted}`, `refs/${wanted}`, wanted]
  for (const name of names) {
    const commit = pick(name)
    if (commit) return { commit, matchedRef: name }
  }
  // 短 SHA（pnpm 允许 `#abc1234`）：只在广告里唯一匹配时才采用。
  if (/^[0-9a-f]{7,39}$/i.test(wanted)) {
    const candidates = new Set()
    for (const oid of [...refs.values(), ...peeled.values()]) if (oid.startsWith(wanted.toLowerCase())) candidates.add(oid)
    if (candidates.size === 1) return { commit: [...candidates][0], matchedRef: 'sha-prefix' }
  }
  return null
}

/**
 * 读 `info/refs` 广告并解析出提交 SHA（主路径，免认证、无配额）。
 * @returns {Promise<{commit:string,matchedRef:string,via:'info-refs'}|{error:string,reason:string,failClosed:boolean,retryable:boolean,status?:number}>}
 */
async function resolveRefViaSmartHttp(source, fetchImpl, signal) {
  const response = await fetchImpl(githubInfoRefsUrl(source), {
    signal,
    headers: { accept: 'application/x-git-upload-pack-advertisement' },
  })
  if (response.status === 404) {
    return { error: `GitHub 上找不到 ${source.owner}/${source.repo}（info/refs HTTP 404）`, reason: 'not-found', failClosed: true, retryable: false }
  }
  if (!response.ok) {
    return { error: `git 引用广告返回 HTTP ${response.status}`, reason: 'http', status: response.status, failClosed: false, retryable: true }
  }
  let advertisement
  try {
    advertisement = parseRefAdvertisement(Buffer.from(await response.arrayBuffer()))
  } catch (error) {
    // 截断/畸形响应多半是传输问题：可重试，但仍不允许回退 npm。
    return { error: `无法解析 git 引用广告：${(error && error.message) || error}`, reason: 'malformed', failClosed: false, retryable: true }
  }
  const resolved = resolveRefFromAdvertisement(advertisement, source.ref)
  if (!resolved) {
    // 广告是权威的：分支/标签确实不存在，重试与 API 都不会变出提交来。
    return { error: `git 引用广告里没有 ${source.ref || 'HEAD'}（${source.owner}/${source.repo}）`, reason: 'not-found', failClosed: true, retryable: false }
  }
  return { commit: resolved.commit, matchedRef: resolved.matchedRef, via: 'info-refs' }
}

/**
 * 用 GitHub REST API 解析 ref（**仅可选回退**：info/refs 也不可用时才试）。
 * 未认证 60 次/小时，共享出口常 403。
 */
async function resolveRefViaApi(source, fetchImpl, signal) {
  const response = await fetchImpl(githubCommitUrl(source), {
    signal,
    headers: { accept: 'application/vnd.github+json', 'user-agent': 'dsh-remote-updater' },
  })
  if (response.status === 404) {
    return { error: `GitHub 上找不到 ${source.owner}/${source.repo} 的引用 ${source.ref || 'HEAD'}（HTTP 404）`, reason: 'not-found', failClosed: true }
  }
  if (response.status === 403 || response.status === 429) {
    return { error: `GitHub API 限流（HTTP ${response.status}，未认证 60 次/小时）`, reason: 'rate-limited', status: response.status, failClosed: false }
  }
  if (!response.ok) {
    return { error: `GitHub API 返回 HTTP ${response.status}`, reason: 'http', status: response.status, failClosed: false }
  }
  const body = await response.json().catch(() => null)
  const commit = String(body?.sha || '').toLowerCase()
  if (!SHA.test(commit)) return { error: 'GitHub API 响应里没有可用的提交 SHA', reason: 'malformed', failClosed: true }
  return { commit, matchedRef: source.ref || 'HEAD', via: 'api' }
}

async function withTimeout(timeoutMs, label, run) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  // 纯看门狗：调用方并不 await 它，必须 unref，否则短命进程会被它多挂数秒。
  if (typeof timer.unref === 'function') timer.unref()
  try {
    return await run(controller.signal)
  } catch (error) {
    if (error?.name === 'AbortError') {
      return { error: `连接 ${label} 超时（${timeoutMs}ms）`, reason: 'timeout', failClosed: false }
    }
    const code = String(error?.cause?.code || error?.code || '')
    return {
      error: `无法连接 ${label}${code ? '（' + code + '）' : ''}`,
      reason: 'network',
      ...(code ? { networkCode: code } : {}),
      failClosed: false,
    }
  } finally {
    clearTimeout(timer)
  }
}

/**
 * 探测 fork 源最新版本。
 *
 * 提交 SHA 的取得方式（按优先级）：
 *   • specifier 里已经钉了完整 40 位 SHA → **直接用它，不发任何 ref 请求**；
 *   • 分支 / 标签 → 读 `info/refs?service=git-upload-pack`（git smart HTTP 的
 *     引用广告，**免认证、不消耗 API 配额**，公开仓库稳定可用）；
 *   • 广告不可用（HTTP 错误 / 畸形 / 传输失败）时才回退 GitHub REST API
 *     ——未认证 60 次/小时，共享出口常 403，所以只当兜底。
 * 拿到不可变 SHA 后，raw（同一 SHA）读版本、codeload 下归档。任一步失败都
 * 返回 `{error}`；**调用方不得因此回退到 npm**（那正是本 bug）。
 *
 * @param {{owner:string, repo:string, ref?:string}} source - parseInstallSpec 的产物。
 * @param {Function} fetchImpl - fetch 替身（测试注入）。
 * @param {number} [timeoutMs] - 看门狗预算。
 * @returns {Promise<{version:string,source:'github',commit:string,ref:string,tarball:string}|{error:string,reason:string,failClosed:boolean}>}
 */
export async function fetchGithubLatest(source, fetchImpl, timeoutMs = 8000) {
  if (!source || source.kind !== 'github') {
    return { error: '不是 GitHub 安装来源，无法按 fork 探测版本', reason: 'unknown-source', failClosed: true }
  }
  return withTimeout(timeoutMs, 'GitHub', async (signal) => {
    const ref = source.ref || ''
    let commit = SHA.test(ref) ? ref.toLowerCase() : ''
    let via = commit ? 'pinned' : ''
    if (!commit) {
      // 主路径：git 引用广告。网络错误就地收敛成可回退的错误对象，而不是让
      // 整个探测直接失败 —— API 回退仍值得一试（例如代理只放行 api.github.com）。
      let resolved
      try {
        resolved = await resolveRefViaSmartHttp(source, fetchImpl, signal)
      } catch (error) {
        if (error?.name === 'AbortError') throw error
        resolved = {
          error: `无法读取 git 引用广告：${(error && error.message) || error}`,
          reason: 'network',
          ...((error?.cause?.code || error?.code) ? { networkCode: String(error.cause?.code || error.code) } : {}),
          failClosed: false,
          retryable: true,
        }
      }
      if (!resolved.commit && resolved.retryable) {
        // 可选回退：只有"广告读不到/解析不了"才试 API；广告明确说"没有这个
        // 引用"是权威结论，不该再用 API 猜（也避免无谓消耗配额）。
        let api
        try {
          api = await resolveRefViaApi(source, fetchImpl, signal)
        } catch (error) {
          if (error?.name === 'AbortError') throw error
          api = { error: `GitHub API 回退失败：${(error && error.message) || error}`, reason: 'network', failClosed: false }
        }
        resolved = api.commit
          ? api
          : { ...resolved, error: resolved.error + '；' + api.error, apiReason: api.reason }
      }
      if (!resolved.commit) {
        return {
          error: resolved.error,
          reason: resolved.reason,
          failClosed: resolved.failClosed === true,
          ...(resolved.status ? { status: resolved.status } : {}),
          ...(resolved.apiReason ? { apiReason: resolved.apiReason } : {}),
        }
      }
      commit = resolved.commit
      via = resolved.via
    }

    const pkgResponse = await fetchImpl(githubRawPackageUrl(source, commit), { signal })
    if (!pkgResponse.ok) {
      return { error: `读取 fork 的 package.json 失败（HTTP ${pkgResponse.status}）`, reason: 'http', status: pkgResponse.status, failClosed: false }
    }
    const pkg = await pkgResponse.json().catch(() => null)
    if (!pkg || pkg.name !== SELF_PACKAGE) {
      return { error: `fork 的 package.json 不是 ${SELF_PACKAGE}（name=${JSON.stringify(pkg?.name ?? null)}），拒绝据此更新`, reason: 'malformed', failClosed: true }
    }
    const version = String(pkg.version || '')
    if (!isVersion(version)) {
      return { error: `fork 的 package.json 版本号不可用：${JSON.stringify(version)}`, reason: 'malformed', failClosed: true }
    }
    return {
      version,
      source: 'github',
      ref: ref || 'HEAD',
      commit,
      // 提交 SHA 是怎么来的（pinned / info-refs / api），供状态与排障。
      commitSource: via,
      tarball: githubTarballUrl(source, commit),
      // 归档字节必须能绑定回这个后缀（见文件头"信任根"）。
      archiveSuffix: githubArchiveSuffix(commit),
    }
  })
}
