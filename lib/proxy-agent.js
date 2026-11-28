// dsh-remote — outbound NETWORK proxies (SOCKS5 / HTTP CONNECT).
//
// `proxy` used to mean exactly one thing: an SSH JUMP HOST. That covers the
// "bastion is itself reachable" topology, but not the one this module exists
// for: a host that can only be reached THROUGH a local proxy (Clash/mihomo's
// mixed port, a corporate HTTP proxy). There the user's only workaround was a
// TUN device that captures every socket on the machine — a system-wide change
// for one connection.
//
// A SOCKS5/HTTP proxy is a different animal from a jump host: it speaks a byte
// protocol, not SSH. So the dialling lives here and both transports share it:
//
//   • native (lib/pool.js)   → `dialThroughProxy()` returns a connected
//                              net.Socket, handed to ssh2 as `sock`.
//   • openssh (lib/openssh.js) → `-o ProxyCommand=<node> proxy-connect.js`,
//                              i.e. this same module in a child process, so
//                              one implementation answers for both.
//
// The descriptor is the machine record's `proxy` object:
//
//   { type: 'socks5' | 'http', host, port, username, password }
//
// `type: 'ssh'` (and any unknown value, for records saved before this field
// existed) stays a jump host and never reaches this module's diallers.
//
// Notes that matter for correctness:
//   • host names are sent to the PROXY unresolved (ATYP=3 / CONNECT authority).
//     That is deliberate: a host that needs a proxy is usually a host whose
//     name only the proxy's side can resolve.
//   • bytes the proxy sends after its handshake reply belong to the tunnel and
//     are unshifted back onto the socket before it is handed over.

import net from 'node:net'
import path from 'node:path'
import { existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

/** Values `proxy.type` may take. `ssh` = the pre-1.5 jump-host meaning. */
export const PROXY_TYPES = Object.freeze(['ssh', 'socks5', 'http'])

const DEFAULT_PROXY_PORTS = Object.freeze({ ssh: 22, socks5: 1080, http: 8080 })

/**
 * Split a user-typed proxy address into `{ host, port }`.
 *
 * People paste what their proxy client shows them: `http://127.0.0.1:7897`, or
 * `127.0.0.1:7897` into the host box while leaving the port box alone. Handed
 * verbatim to `net.connect()`, either becomes a DNS lookup for the literal
 * string and fails with `getaddrinfo ENOTFOUND http://127.0.0.1` — an error that
 * reads like "no such machine" instead of "that field holds a URL".
 *
 * Normalizing HERE means every consumer (native pool, ProxyCommand bridge,
 * settings-page probe) sees the same clean host. A port typed INSIDE the
 * address wins over the port box: it is the more specific thing the user wrote.
 *
 * @param {string} address - raw host field.
 * @param {number|string} [port] - the separate port box.
 * @param {number} [fallbackPort] - type default when neither supplies one.
 * @returns {{host: string, port: number}}
 */
export function splitProxyAddress(address, port, fallbackPort) {
  let h = String(address || '').trim()
  h = h.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '')   // scheme://
  const cut = h.search(/[/?#]/)                        // path / query / fragment
  if (cut >= 0) h = h.slice(0, cut)
  const at = h.lastIndexOf('@')                        // user:pass@host
  if (at >= 0) h = h.slice(at + 1)
  let inline = 0
  if (h.startsWith('[')) {
    const end = h.indexOf(']')
    if (end > 0) {
      const tail = h.slice(end + 1)
      h = h.slice(1, end)
      const m = /^:(\d{1,5})$/.exec(tail)
      if (m) inline = Number(m[1])
    }
  } else {
    const m = /^(.*):(\d{1,5})$/.exec(h)
    // A bare IPv6 literal also contains ':' — only split when the left side is
    // not itself an address (and not a bracketed one we already handled).
    if (m && !m[1].includes(':')) { h = m[1]; inline = Number(m[2]) }
  }
  return { host: h, port: inline || Number(port) || Number(fallbackPort) || 0 }
}

/**
 * Normalize a machine's `proxy` field.
 *
 * @param {any} proxy - the raw record field (may be null/undefined).
 * @returns {null | {type: 'ssh'|'socks5'|'http', host: string, port: number, username: string, password: string}}
 *   null when there is no usable proxy (no host).
 */
export function normalizeProxy(proxy) {
  if (!proxy || typeof proxy !== 'object') return null
  const raw = String(proxy.host || '').trim()
  if (!raw) return null
  const rawType = String(proxy.type || '').trim().toLowerCase()
  const type = rawType === 'socks5' || rawType === 'http' ? rawType : 'ssh'
  const { host, port } = splitProxyAddress(raw, proxy.port, DEFAULT_PROXY_PORTS[type])
  if (!host) return null
  return {
    type,
    host,
    port,
    username: String(proxy.username || ''),
    password: String(proxy.password || ''),
  }
}

/** Is this `proxy` a NETWORK proxy (SOCKS5/HTTP) rather than an SSH jump host? */
export function isNetworkProxy(proxy) {
  const p = normalizeProxy(proxy)
  return !!p && p.type !== 'ssh'
}

/** Human-readable label used in errors and screenshots of the settings page. */
export function proxyLabel(proxy) {
  const p = normalizeProxy(proxy)
  if (!p) return 'proxy'
  return `${p.type === 'http' ? 'HTTP' : 'SOCKS5'} proxy ${p.host}:${p.port}`
}

// ── byte plumbing ────────────────────────────────────────────────────────────

/** Buffered reader over a socket, so the handshakes stay synchronous-looking. */
class SocketReader {
  constructor(socket) {
    this.socket = socket
    this.buf = Buffer.alloc(0)
    this.waiter = null
    this.error = null
    this.ended = false
    this.onData = (chunk) => {
      this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk
      this._pump()
    }
    this.onError = (err) => {
      this.error = err
      this._pump()
    }
    this.onEnd = () => {
      this.ended = true
      this._pump()
    }
    socket.on('data', this.onData)
    socket.on('error', this.onError)
    socket.on('end', this.onEnd)
    socket.on('close', this.onEnd)
  }

  _pump() {
    const waiter = this.waiter
    if (!waiter) return
    this.waiter = null
    waiter()
  }

  /** Resolve with exactly `n` bytes; rejects on error/EOF before that. */
  read(n) {
    return new Promise((resolve, reject) => {
      const attempt = () => {
        if (this.error) return reject(this.error)
        if (this.buf.length >= n) {
          const out = Buffer.from(this.buf.subarray(0, n))
          this.buf = this.buf.subarray(n)
          return resolve(out)
        }
        if (this.ended) return reject(new Error('proxy closed the connection during the handshake'))
        this.waiter = attempt
      }
      this.waiter = attempt
      attempt()
    })
  }

  /** Resolve with everything up to and INCLUDING `separator` (bounded). */
  readUntil(separator, max) {
    return new Promise((resolve, reject) => {
      const attempt = () => {
        if (this.error) return reject(this.error)
        const at = this.buf.indexOf(separator)
        if (at >= 0) {
          const end = at + separator.length
          const out = Buffer.from(this.buf.subarray(0, end))
          this.buf = this.buf.subarray(end)
          return resolve(out)
        }
        if (this.buf.length > max) return reject(new Error(`proxy reply header is larger than ${max} bytes`))
        if (this.ended) return reject(new Error('proxy closed the connection during the handshake'))
        this.waiter = attempt
      }
      this.waiter = attempt
      attempt()
    })
  }

  /**
   * Detach: stop consuming, and give any already-buffered tunnel bytes back to
   * the socket. ssh2 (or the ProxyCommand's stdio bridge) owns them from here.
   *
   * The socket is PAUSED before the hand-off on purpose. Removing the last
   * 'data' listener does not pause a Readable, so between this call and ssh2
   * attaching its own listener the socket would still be in flowing mode — and
   * a server banner that arrives in that window (SSH servers may speak first)
   * would be emitted to nobody and lost. Paused, the bytes stay buffered until
   * ssh2 resumes the stream.
   */
  release() {
    this.socket.pause()
    this.socket.removeListener('data', this.onData)
    this.socket.removeListener('error', this.onError)
    this.socket.removeListener('end', this.onEnd)
    this.socket.removeListener('close', this.onEnd)
    const rest = this.buf
    this.buf = Buffer.alloc(0)
    if (rest.length) this.socket.unshift(rest)
  }
}

// ── address encoding ─────────────────────────────────────────────────────────

/** Expand a textual IPv6 address to 16 bytes; null when it cannot be parsed. */
export function ipv6ToBuffer(text) {
  let s = String(text || '')
  const zone = s.indexOf('%')
  if (zone >= 0) s = s.slice(0, zone)
  if (!net.isIPv6(s)) return null
  // An embedded IPv4 tail (::ffff:1.2.3.4) occupies the last two groups.
  if (s.includes('.')) {
    const at = s.lastIndexOf(':')
    const v4 = s.slice(at + 1).split('.').map((n) => Number(n))
    if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null
    s = s.slice(0, at + 1) + ((v4[0] << 8) | v4[1]).toString(16) + ':' + ((v4[2] << 8) | v4[3]).toString(16)
  }
  let groups
  if (s.includes('::')) {
    const [head, tail] = s.split('::')
    const h = head ? head.split(':') : []
    const t = tail ? tail.split(':') : []
    const missing = 8 - h.length - t.length
    if (missing < 1) return null
    groups = [...h, ...Array(missing).fill('0'), ...t]
  } else {
    groups = s.split(':')
  }
  if (groups.length !== 8) return null
  const out = Buffer.alloc(16)
  for (let i = 0; i < 8; i++) {
    const n = parseInt(groups[i] || '0', 16)
    if (!Number.isInteger(n) || n < 0 || n > 0xffff) return null
    out.writeUInt16BE(n, i * 2)
  }
  return out
}

/** SOCKS5 destination address: IPv4 / IPv6 literal, else a domain name. */
export function encodeSocks5Address(host) {
  const h = String(host || '')
  if (net.isIPv4(h)) return Buffer.from([0x01, ...h.split('.').map(Number)])
  if (net.isIPv6(h)) {
    const bytes = ipv6ToBuffer(h)
    if (!bytes) throw new Error(`unsupported IPv6 address: ${h}`)
    return Buffer.concat([Buffer.from([0x04]), bytes])
  }
  const name = Buffer.from(h, 'utf8')
  if (!name.length || name.length > 255) throw new Error(`host name too long for SOCKS5: ${h}`)
  return Buffer.concat([Buffer.from([0x03, name.length]), name])
}

// ── handshakes ───────────────────────────────────────────────────────────────

const SOCKS5_REPLIES = Object.freeze({
  1: 'general SOCKS server failure',
  2: 'connection not allowed by ruleset',
  3: 'network unreachable',
  4: 'host unreachable',
  5: 'connection refused',
  6: 'TTL expired',
  7: 'command not supported',
  8: 'address type not supported',
})

async function socks5Handshake(reader, proxy, target) {
  const wantsAuth = !!(proxy.username || proxy.password)
  const methods = wantsAuth ? [0x00, 0x02] : [0x00]
  reader.socket.write(Buffer.from([0x05, methods.length, ...methods]))
  const [ver, method] = await reader.read(2)
  if (ver !== 0x05) throw new Error(`not a SOCKS5 proxy (it answered version ${ver})`)
  if (method === 0xff) {
    throw new Error(wantsAuth
      ? 'the SOCKS5 proxy accepted none of the offered authentication methods (no-auth, username/password)'
      : 'the SOCKS5 proxy requires authentication — fill in the machine\'s proxy username and password')
  }
  if (method === 0x02) {
    if (!wantsAuth) throw new Error('the SOCKS5 proxy asked for username/password but none is configured')
    const user = Buffer.from(proxy.username, 'utf8')
    const pass = Buffer.from(proxy.password, 'utf8')
    if (user.length > 255 || pass.length > 255) throw new Error('SOCKS5 username/password must be at most 255 bytes each')
    reader.socket.write(Buffer.concat([
      Buffer.from([0x01, user.length]), user,
      Buffer.from([pass.length]), pass,
    ]))
    const [authVer, status] = await reader.read(2)
    if (authVer !== 0x01 || status !== 0x00) throw new Error('the SOCKS5 proxy rejected the username/password')
  } else if (method !== 0x00) {
    throw new Error(`the SOCKS5 proxy chose an unsupported authentication method (0x${method.toString(16)})`)
  }

  const portBuf = Buffer.alloc(2)
  portBuf.writeUInt16BE(Number(target.port) || 22, 0)
  reader.socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), encodeSocks5Address(target.host), portBuf]))

  const head = await reader.read(4)
  if (head[0] !== 0x05) throw new Error(`bad SOCKS5 reply version (${head[0]})`)
  const reply = head[1]
  const atyp = head[3]
  // Consume the bound address + port; their content is irrelevant here.
  if (atyp === 0x01) await reader.read(4 + 2)
  else if (atyp === 0x04) await reader.read(16 + 2)
  else if (atyp === 0x03) {
    const [len] = await reader.read(1)
    await reader.read(len + 2)
  } else {
    throw new Error(`the SOCKS5 proxy sent an unknown address type (0x${atyp.toString(16)})`)
  }
  if (reply !== 0x00) {
    throw new Error(`SOCKS5 refused CONNECT to ${target.host}:${target.port}: ${SOCKS5_REPLIES[reply] || `error code ${reply}`}`)
  }
}

async function httpConnectHandshake(reader, proxy, target) {
  const authority = `${target.host}:${target.port}`
  const lines = [`CONNECT ${authority} HTTP/1.1`, `Host: ${authority}`]
  if (proxy.username || proxy.password) {
    const basic = Buffer.from(`${proxy.username}:${proxy.password}`, 'utf8').toString('base64')
    lines.push(`Proxy-Authorization: Basic ${basic}`)
  }
  reader.socket.write(lines.join('\r\n') + '\r\n\r\n')
  const head = await reader.readUntil(Buffer.from('\r\n\r\n'), 64 * 1024)
  const text = head.toString('latin1')
  const m = /^HTTP\/\d\.\d\s+(\d{3})(?:\s+([^\r\n]*))?/.exec(text)
  if (!m) throw new Error('the HTTP proxy sent an invalid CONNECT reply')
  const code = Number(m[1])
  const reason = String(m[2] || '').trim()
  if (code === 407) {
    throw new Error('the HTTP proxy requires authentication (407) — fill in the machine\'s proxy username and password')
  }
  if (code < 200 || code >= 300) {
    throw new Error(`HTTP proxy refused CONNECT to ${authority}: ${code}${reason ? ` ${reason}` : ''}`)
  }
}

// ── dialling ─────────────────────────────────────────────────────────────────

/** Open the TCP connection to the PROXY itself, with a bounded handshake wait. */
function openProxyTcp(proxy, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: proxy.host, port: proxy.port })
    let timer = null
    const done = (err) => {
      if (timer) clearTimeout(timer)
      timer = null
      socket.removeListener('connect', onConnect)
      socket.removeListener('error', onError)
      if (err) {
        try { socket.destroy() } catch { /* already gone */ }
        reject(err)
      } else {
        resolve(socket)
      }
    }
    const onConnect = () => done(null)
    const onError = (err) => done(new Error(`${proxyLabel(proxy)} unreachable: ${err.message}`))
    socket.once('connect', onConnect)
    socket.once('error', onError)
    timer = setTimeout(() => done(new Error(`${proxyLabel(proxy)} timed out after ${timeoutMs}ms`)), timeoutMs)
    if (typeof timer.unref === 'function') timer.unref()
  })
}

/**
 * Open a socket to `host:port` THROUGH a SOCKS5/HTTP proxy.
 *
 * @param {object} proxy - machine `proxy` descriptor (type socks5|http).
 * @param {{host: string, port: number, timeoutMs?: number}} target
 * @returns {Promise<net.Socket>} a connected socket already speaking to the target.
 */
export async function dialThroughProxy(proxy, { host, port, timeoutMs = 15000 } = {}) {
  const p = normalizeProxy(proxy)
  if (!p || p.type === 'ssh') throw new Error('dialThroughProxy: not a SOCKS5/HTTP proxy')
  const target = { host: String(host || '').trim(), port: Number(port) || 22 }
  if (!target.host) throw new Error('dialThroughProxy: no target host')

  const ms = Number(timeoutMs) > 0 ? Number(timeoutMs) : 15000
  const socket = await openProxyTcp(p, ms)
  const reader = new SocketReader(socket)
  let deadline = null
  try {
    deadline = setTimeout(() => socket.destroy(new Error(`${proxyLabel(p)} handshake timed out after ${ms}ms`)), ms)
    if (typeof deadline.unref === 'function') deadline.unref()
    if (p.type === 'socks5') await socks5Handshake(reader, p, target)
    else await httpConnectHandshake(reader, p, target)
    reader.release()
    try { socket.setNoDelay(true) } catch { /* not a TCP socket */ }
    return socket
  } catch (err) {
    try { socket.destroy() } catch { /* already gone */ }
    const detail = String((err && err.message) || err)
    throw new Error(`${proxyLabel(p)}: ${detail}`)
  } finally {
    if (deadline) clearTimeout(deadline)
  }
}

// ── the ProxyCommand helper (openssh backend) ────────────────────────────────

/**
 * The Node executable that can run `lib/proxy-connect.js`.
 *
 * The host runs as an Electron app: its `process.execPath` is a GUI executable
 * and is NOT usable as a ProxyCommand interpreter directly (it is not on a
 * console and its stdio cannot carry the tunnel). DSH ships a real Node under
 * `resources/runtime/primary-runtime/dependencies/node/bin/`, which is what
 * this resolves; in a plain Node process (tests, CLI) `process.execPath` is
 * already Node. Returns '' when nothing usable exists — the caller turns that
 * into a configuration error instead of a broken proxy command.
 *
 * @returns {string}
 */
export function resolveNodeBinary() {
  const isElectron = !!process.versions.electron
  const candidates = []
  if (isElectron && process.resourcesPath) {
    const exe = process.platform === 'win32' ? 'node.exe' : 'node'
    candidates.push(path.join(process.resourcesPath, 'runtime', 'primary-runtime', 'dependencies', 'node', 'bin', exe))
    // Older/newer layouts: <install>/runtime/bin/node(.exe)
    candidates.push(path.join(path.dirname(process.resourcesPath), 'runtime', 'bin', exe))
  }
  if (!isElectron && process.execPath) candidates.push(process.execPath)
  // Electron's own executable works when ELECTRON_RUN_AS_NODE is inherited
  // (DSH already sets it for its child processes) — a weaker fallback, but a
  // working one on installs without the packaged Node runtime.
  if (isElectron && process.execPath) candidates.push(process.execPath)
  for (const candidate of candidates) {
    if (!candidate) continue
    if (existsSync(candidate)) return candidate
  }
  // Last resort: a `node` on PATH (plain installs and developer machines).
  return findNodeOnPath()
}

/** Resolve `node` through PATH without spawning anything (baseSshArgs is hot). */
function findNodeOnPath() {
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', ''] : ['']
  for (const dir of String(process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue
    for (const ext of exts) {
      const candidate = path.join(dir, `node${ext}`)
      if (existsSync(candidate)) return candidate
    }
  }
  return ''
}

/**
 * The ProxyCommand string for the openssh backend.
 *
 * Format: `"<node>" "<proxy-connect.js>" %h %p` — ssh expands %h/%p, and the
 * proxy credentials travel in the environment (`DSH_REMOTE_PROXY_SPEC`), never
 * on this command line: a command line is readable from any process list.
 *
 * @param {object} config - the pool config (reads config.proxy).
 * @returns {string} '' when the config carries no network proxy.
 */
export function proxyCommandLine(config) {
  if (!isNetworkProxy(config && config.proxy)) return ''
  const node = resolveNodeBinary()
  if (!node) return ''
  const script = path.join(path.dirname(fileURLToPath(import.meta.url)), 'proxy-connect.js')
  const quote = (v) => (/[\s"]/.test(v) ? `"${v.replace(/"/g, '\\"')}"` : v)
  return `${quote(node)} ${quote(script)} %h %p`
}

/**
 * The environment that carries the proxy descriptor to `proxy-connect.js`.
 * Empty when the machine has no network proxy.
 */
export function proxyEnv(config) {
  if (!isNetworkProxy(config && config.proxy)) return null
  const p = normalizeProxy(config.proxy)
  const timeoutMs = Number(config && config.connectTimeoutMs) > 0 ? Number(config.connectTimeoutMs) : 15000
  return {
    DSH_REMOTE_PROXY_SPEC: JSON.stringify({
      type: p.type, host: p.host, port: p.port,
      username: p.username, password: p.password,
    }),
    DSH_REMOTE_PROXY_TIMEOUT_MS: String(timeoutMs),
  }
}