// SOCKS5 / HTTP CONNECT proxies: the byte protocols behind `dialThroughProxy()`.
//
// `proxy` used to mean exactly one thing — an SSH jump host, translated to `-J`.
// A network proxy is unrelated: ssh speaks neither SOCKS5 nor HTTP, so the
// connection is dialled here and handed over as a socket (native backend) or
// through lib/proxy-connect.js as a ProxyCommand (system-OpenSSH backend).
//
// A handshake bug in this path does not look like a protocol bug to the user; it
// looks like "the machine is unreachable" on their laptop. So every branch of
// both handshakes is pinned against a LOCAL fake proxy — nothing in this file
// touches the network, and no credential, key or config file is involved.
//
// Covered:
//   • the pure helpers (normalizeProxy / isNetworkProxy / address encoding),
//   • SOCKS5 no-auth and RFC 1929 username/password, including the failure codes,
//   • HTTP CONNECT, including Basic credentials and the 407/403 replies,
//   • the openssh translation (ProxyCommand vs. -J) and the stdio bridge that
//     ProxyCommand actually runs,
//   • the handshake deadline — a proxy that accepts and then says nothing.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  normalizeProxy,
  splitProxyAddress,
  isNetworkProxy,
  ipv6ToBuffer,
  encodeSocks5Address,
  dialThroughProxy,
  proxyCommandLine,
  proxyEnv,
  resolveNodeBinary,
} from '../lib/proxy-agent.js'
import { baseSshArgs, sshSpawnEnv } from '../lib/openssh.js'
import { connectTargetFor, applyConnectTarget } from '../lib/connect-target.js'

// ── fake proxies ─────────────────────────────────────────────────────────────

/** Attach listen/close/port plumbing and per-connection socket reaping. */
function proxyHandle(server, extra = {}) {
  const sockets = new Set()
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
  })
  return {
    ...extra,
    port: 0,
    async listen() {
      this.port = await new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(0, '127.0.0.1', () => resolve(server.address().port))
      })
      return this
    },
    async close() {
      for (const socket of sockets) {
        try { socket.destroy() } catch { /* already gone */ }
      }
      await new Promise((resolve) => server.close(() => resolve()))
    },
  }
}

/**
 * A minimal SOCKS5 proxy.
 *
 * `auth`:
 *   'none'       — answer 0x00 (no authentication) and accept CONNECT.
 *   'password'   — demand 0x02 and verify RFC 1929 against `credentials`.
 *   'reject-all' — answer 0xff, i.e. a proxy that refuses every offered method.
 *
 * `reply` is the CONNECT REP byte (0x00 success, 0x05 connection refused, ...).
 * A successful CONNECT turns the connection into an echo tunnel; `banner` is
 * written into the tunnel immediately, i.e. before the client has attached
 * anything (an SSH server may speak first).
 *
 * `records` captures what the handshake actually said — that is the interesting
 * part of these tests.
 */
function startSocks5({
  auth = 'none',
  credentials = { username: 'user', password: 'pass' },
  reply = 0x00,
  banner = '',
} = {}) {
  const records = []
  const server = net.createServer((socket) => {
    socket.on('error', () => { /* the client may hang up mid-handshake */ })
    const record = {
      greetingVersion: null, methods: [], authMethod: null, authVersion: null,
      username: '', command: null, atyp: null, host: null, port: null,
    }
    records.push(record)
    let buf = Buffer.alloc(0)
    let stage = 'greeting'
    const take = (n) => { const out = buf.subarray(0, n); buf = buf.subarray(n); return out }

    const handshake = () => {
      for (;;) {
        if (stage === 'greeting') {
          if (buf.length < 2) return
          const nmethods = buf[1]
          if (buf.length < 2 + nmethods) return
          const frame = take(2 + nmethods)
          record.greetingVersion = frame[0]
          record.methods = [...frame.subarray(2)]
          if (auth === 'reject-all') {
            record.authMethod = 0xff
            socket.end(Buffer.from([0x05, 0xff]))
            stage = 'dead'
            return
          }
          if (auth === 'password' && record.methods.includes(0x02)) {
            record.authMethod = 0x02
            socket.write(Buffer.from([0x05, 0x02]))
            stage = 'auth'
            continue
          }
          if (record.methods.includes(0x00)) {
            record.authMethod = 0x00
            socket.write(Buffer.from([0x05, 0x00]))
            stage = 'request'
            continue
          }
          record.authMethod = 0xff
          socket.end(Buffer.from([0x05, 0xff]))
          stage = 'dead'
          return
        }

        if (stage === 'auth') {
          // RFC 1929: VER, ULEN, UNAME, PLEN, PASSWD.
          if (buf.length < 2) return
          const ulen = buf[1]
          if (buf.length < 2 + ulen + 1) return
          const plen = buf[2 + ulen]
          if (buf.length < 2 + ulen + 1 + plen) return
          const frame = take(2 + ulen + 1 + plen)
          record.authVersion = frame[0]
          record.username = frame.subarray(2, 2 + ulen).toString('utf8')
          const password = frame.subarray(2 + ulen + 1, 2 + ulen + 1 + plen).toString('utf8')
          const ok = record.authVersion === 0x01 &&
            record.username === credentials.username &&
            password === credentials.password
          socket.write(Buffer.from([0x01, ok ? 0x00 : 0x01]))
          if (!ok) { stage = 'dead'; socket.end(); return }
          stage = 'request'
          continue
        }

        if (stage === 'request') {
          if (buf.length < 4) return
          const atyp = buf[3]
          let total
          if (atyp === 0x01) total = 10 // VER CMD RSV ATYP + 4 + 2
          else if (atyp === 0x04) total = 22
          else if (atyp === 0x03) {
            if (buf.length < 5) return
            total = 5 + buf[4] + 2
          } else {
            stage = 'dead'
            socket.destroy()
            return
          }
          if (buf.length < total) return
          const frame = take(total)
          record.command = frame[1]
          record.atyp = atyp
          if (atyp === 0x01) {
            record.host = [...frame.subarray(4, 8)].join('.')
            record.addr = Buffer.from(frame.subarray(4, 8))
          } else if (atyp === 0x04) {
            record.host = [...frame.subarray(4, 20)].map((n) => n.toString(16)).join(':')
            record.addr = Buffer.from(frame.subarray(4, 20))
          } else {
            record.host = frame.subarray(5, 5 + frame[4]).toString('utf8')
            record.addr = Buffer.from(frame.subarray(5, 5 + frame[4]))
          }
          record.port = frame.readUInt16BE(total - 2)
          // Bound address in the reply is deliberately bogus: nothing reads it.
          socket.write(Buffer.from([0x05, reply, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90]))
          if (reply !== 0x00) { stage = 'dead'; socket.end(); return }
          stage = 'tunnel'
          if (buf.length) socket.write(buf)
          buf = Buffer.alloc(0)
          if (banner) socket.write(Buffer.from(banner, 'utf8'))
          socket.pipe(socket)
          return
        }

        return
      }
    }

    socket.on('data', (chunk) => {
      if (stage === 'dead' || stage === 'tunnel') return
      buf = Buffer.concat([buf, chunk])
      handshake()
    })
  })
  return proxyHandle(server, { records })
}

/**
 * A minimal HTTP CONNECT proxy.
 *
 * Parses the request head, records it, and — on success — answers
 * `HTTP/1.1 200 Connection established` and echoes the tunnel. `status` forces
 * a different code; `requireAuth: 'user:pass'` answers 407 unless the request
 * carries the matching Basic credential (the point of the auth test is that the
 * client encodes it exactly as RFC 7617 says).
 */
function startHttpConnect({ status = 200, requireAuth = '' } = {}) {
  const requests = []
  const server = net.createServer((socket) => {
    socket.on('error', () => { /* the client may hang up mid-handshake */ })
    let buf = Buffer.alloc(0)
    let stage = 'head'
    socket.on('data', (chunk) => {
      if (stage !== 'head') return
      buf = Buffer.concat([buf, chunk])
      const at = buf.indexOf('\r\n\r\n')
      if (at < 0) return
      const head = buf.subarray(0, at).toString('latin1')
      const rest = buf.subarray(at + 4)
      buf = Buffer.alloc(0)
      stage = 'dead'
      const lines = head.split('\r\n')
      const record = { requestLine: lines[0], headers: {} }
      for (const line of lines.slice(1)) {
        const colon = line.indexOf(':')
        if (colon > 0) record.headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim()
      }
      requests.push(record)
      const expected = requireAuth ? `Basic ${Buffer.from(requireAuth, 'utf8').toString('base64')}` : ''
      const code = expected && record.headers['proxy-authorization'] !== expected ? 407 : status
      const reason = { 200: 'Connection established', 403: 'Forbidden', 407: 'Proxy Authentication Required' }[code] || 'Failure'
      socket.write(`HTTP/1.1 ${code} ${reason}\r\n\r\n`)
      if (code !== 200) { socket.end(); return }
      stage = 'tunnel'
      if (rest.length) socket.write(rest)
      socket.pipe(socket)
    })
  })
  return proxyHandle(server, { requests })
}

// ── test plumbing ────────────────────────────────────────────────────────────

/**
 * Read exactly `n` bytes out of an established tunnel.
 *
 * `dialThroughProxy()` hands the socket over PAUSED on purpose (see
 * SocketReader.release): editing the listener set does not stop a flowing
 * Readable, so between the hand-off and ssh2's own listeners an early server
 * banner would be emitted to nobody and lost. ssh2 calls `sock.resume()` in its
 * onConnect, so a bare consumer like this test has to do the same.
 */
function readTunnel(socket, n) {
  return new Promise((resolve, reject) => {
    let got = Buffer.alloc(0)
    const timer = setTimeout(() => finish(new Error(`the tunnel delivered ${got.length} of ${n} expected bytes`)), 5000)
    const onData = (chunk) => {
      got = Buffer.concat([got, chunk])
      if (got.length >= n) finish(null)
    }
    const onError = (err) => finish(err)
    const finish = (err) => {
      clearTimeout(timer)
      socket.removeListener('data', onData)
      socket.removeListener('error', onError)
      if (err) reject(err)
      else resolve(got)
    }
    socket.on('data', onData)
    socket.on('error', onError)
    socket.resume()
  })
}

/** Write `text` through an established tunnel and resolve the echoed bytes. */
function echoRoundTrip(socket, text) {
  const want = Buffer.from(text, 'utf8')
  const received = readTunnel(socket, want.length)
  socket.write(want)
  return received
}

/** The PATH entry, under whichever key case this platform stored it. */
function pathEntry(env) {
  const key = Object.keys(env).find((name) => /^path$/i.test(name))
  return key ? env[key] : undefined
}

/** Reserve a loopback port and release it again: guaranteed to be CLOSED. */
async function closedPort() {
  const server = net.createServer()
  const port = await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)))
  await new Promise((resolve) => server.close(() => resolve()))
  return port
}

/** `assert.rejects` with a message assertion, kept short at the call sites. */
async function rejectsWith(promise, pattern, label) {
  await assert.rejects(promise, (err) => {
    assert.match(String(err && err.message), pattern, label)
    return true
  }, label)
}

const PROXY_NODE = resolveNodeBinary()
const noNodeSkip = PROXY_NODE ? false : 'no Node executable is resolvable here, so no ProxyCommand can be built'

// ── pure helpers ─────────────────────────────────────────────────────────────

test('normalizeProxy: a record saved before `type` existed is an SSH jump host on 22', () => {
  const p = normalizeProxy({ host: 'bastion.corp' })
  assert.deepEqual(p, { type: 'ssh', host: 'bastion.corp', port: 22, username: '', password: '' })
})

test('normalizeProxy: each network type gets ITS default port, not 22', () => {
  assert.equal(normalizeProxy({ type: 'socks5', host: 'h' }).port, 1080)
  assert.equal(normalizeProxy({ type: 'http', host: 'h' }).port, 8080)
  assert.equal(normalizeProxy({ type: 'ssh', host: 'h' }).port, 22)
  // An explicit port always wins over the default.
  assert.equal(normalizeProxy({ type: 'socks5', host: 'h', port: 7897 }).port, 7897)
})

test('normalizeProxy: an unknown type falls back to the SSH jump host', () => {
  assert.equal(normalizeProxy({ type: 'socks4', host: 'h' }).type, 'ssh')
  assert.equal(normalizeProxy({ type: 'socks4', host: 'h' }).port, 22)
})

test('normalizeProxy: no usable host means "no proxy" (null), never a half record', () => {
  assert.equal(normalizeProxy(null), null)
  assert.equal(normalizeProxy(undefined), null)
  assert.equal(normalizeProxy({}), null)
  assert.equal(normalizeProxy({ type: 'socks5' }), null)
  assert.equal(normalizeProxy({ host: '   ' }), null)
  assert.equal(normalizeProxy('socks5://127.0.0.1:1080'), null, 'a string is not a proxy descriptor')
})

test('normalizeProxy: type is case-insensitive and host is trimmed', () => {
  const p = normalizeProxy({ type: 'SOCKS5', host: ' 127.0.0.1 ', username: 'u', password: 'p' })
  assert.equal(p.type, 'socks5')
  assert.equal(p.host, '127.0.0.1')
  assert.equal(p.username, 'u')
  assert.equal(p.password, 'p')
})

// Regression: the settings page accepts what a proxy client shows you, and
// people paste the whole URL. Feeding that to net.connect() resolves the
// literal "http://127.0.0.1" as a DNS name and fails with
// `getaddrinfo ENOTFOUND http://127.0.0.1` — which reads like "host not found"
// rather than "that box holds a URL". Cleaned at the parser, every consumer
// (native pool, ProxyCommand bridge, probe) gets a dialable host.
test('normalizeProxy: a URL pasted into the host box is reduced to host + port', () => {
  const http = normalizeProxy({ type: 'http', host: 'http://127.0.0.1', port: 7897 })
  assert.deepEqual({ host: http.host, port: http.port }, { host: '127.0.0.1', port: 7897 })

  const withPort = normalizeProxy({ type: 'socks5', host: 'socks5://127.0.0.1:7898' })
  assert.deepEqual({ host: withPort.host, port: withPort.port }, { host: '127.0.0.1', port: 7898 })
  assert.equal(withPort.type, 'socks5', 'the scheme must not change the configured type')

  // Port typed INSIDE the address wins over the separate port box (7897 is the
  // box default people leave alone), while the box wins when the address has none.
  assert.equal(normalizeProxy({ type: 'http', host: 'http://127.0.0.1:7899', port: 7897 }).port, 7899)
  assert.equal(normalizeProxy({ type: 'http', host: '127.0.0.1', port: 7897 }).port, 7897)

  // Trailing slash / path / credentials must not survive either.
  const messy = normalizeProxy({ type: 'http', host: 'HTTP://user:secret@10.0.0.1:8081/proxy?x=1' })
  assert.deepEqual({ host: messy.host, port: messy.port }, { host: '10.0.0.1', port: 8081 })

  // A bare scheme with no host is still "no proxy", never a dial to ''.
  assert.equal(normalizeProxy({ type: 'http', host: 'http://' }), null)
})

test('splitProxyAddress: brackets, IPv6 literals and the port fallback', () => {
  assert.deepEqual(splitProxyAddress('[::1]:7897', 0, 1080), { host: '::1', port: 7897 })
  assert.deepEqual(splitProxyAddress('::1', 0, 1080), { host: '::1', port: 1080 }, 'a bare IPv6 literal must not be split at its colons')
  assert.deepEqual(splitProxyAddress('127.0.0.1', 0, 8080), { host: '127.0.0.1', port: 8080 })
  assert.deepEqual(splitProxyAddress('proxy.local:3128', 7897, 8080), { host: 'proxy.local', port: 3128 })
  assert.deepEqual(splitProxyAddress('  ', 0, 8080), { host: '', port: 8080 })
})

test('isNetworkProxy: only socks5 and http are network proxies', () => {
  assert.equal(isNetworkProxy({ type: 'socks5', host: 'h' }), true)
  assert.equal(isNetworkProxy({ type: 'http', host: 'h' }), true)
  assert.equal(isNetworkProxy({ type: 'ssh', host: 'h' }), false)
  assert.equal(isNetworkProxy({ host: 'bastion' }), false, 'a legacy record is a jump host')
  assert.equal(isNetworkProxy({ type: 'socks4', host: 'h' }), false)
  assert.equal(isNetworkProxy(null), false)
  assert.equal(isNetworkProxy({ type: 'socks5' }), false, 'no host, no proxy')
})

test('ipv6ToBuffer: loopback, compressed, fully expanded and v4-mapped forms', () => {
  const loopback = ipv6ToBuffer('::1')
  assert.equal(loopback.length, 16)
  assert.deepEqual([...loopback], [...Array(15).fill(0), 1])

  const compressed = ipv6ToBuffer('2001:db8::1')
  assert.deepEqual([...compressed], [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])

  // The same address written out in full must produce the same bytes.
  assert.deepEqual([...ipv6ToBuffer('2001:0db8:0000:0000:0000:0000:0000:0001')], [...compressed])

  // An embedded IPv4 tail occupies the last two groups (::ffff:1.2.3.4).
  const mapped = ipv6ToBuffer('::ffff:1.2.3.4')
  assert.deepEqual([...mapped], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4])

  // A zone index is not part of the address.
  assert.deepEqual([...ipv6ToBuffer('fe80::1%eth0')], [...ipv6ToBuffer('fe80::1')])

  assert.equal(ipv6ToBuffer('not-an-address'), null)
  assert.equal(ipv6ToBuffer(''), null)
  assert.equal(ipv6ToBuffer(null), null)
})

test('encodeSocks5Address: IPv4 0x01, domain 0x03 + length, IPv6 0x04', () => {
  assert.deepEqual([...encodeSocks5Address('10.1.2.3')], [0x01, 10, 1, 2, 3])

  const name = 'target.internal'
  const encoded = encodeSocks5Address(name)
  assert.equal(encoded[0], 0x03)
  assert.equal(encoded[1], name.length)
  assert.equal(encoded.subarray(2).toString('utf8'), name)

  const v6 = encodeSocks5Address('::1')
  assert.equal(v6[0], 0x04)
  assert.equal(v6.length, 17)
  assert.deepEqual([...v6.subarray(1)], [...Array(15).fill(0), 1])

  assert.throws(() => encodeSocks5Address('a'.repeat(256)), /too long/)
})

test('proxyCommandLine: the descriptor reaching the command line carries no credentials', () => {
  const config = {
    proxy: { type: 'socks5', host: '127.0.0.1', port: 7897, username: 'alice', password: 'topsecret-proxy-password' },
  }
  const command = proxyCommandLine(config)
  if (!PROXY_NODE) {
    // By design: no Node, no ProxyCommand — baseSshArgs turns that into an error.
    assert.equal(command, '')
  } else {
    assert.match(command, /proxy-connect\.js/)
    assert.match(command, / %h %p$/)
    assert.ok(!command.includes('topsecret-proxy-password'), 'a command line is readable from any process list')
    assert.ok(!command.includes('alice'))
  }
  assert.equal(proxyCommandLine({ proxy: { host: 'bastion' } }), '', 'a jump host is not a ProxyCommand')
  assert.equal(proxyCommandLine({}), '')
  assert.equal(proxyCommandLine(null), '')
})

test('resolveNodeBinary: in a plain Node process it resolves to the running Node', () => {
  if (!PROXY_NODE) return // tolerated: a machine with no resolvable Node cannot run the bridge
  assert.equal(PROXY_NODE, process.execPath)
  assert.ok(existsSync(PROXY_NODE))
})

test('dialThroughProxy: an SSH jump host is not a network proxy', async () => {
  await rejectsWith(dialThroughProxy({ type: 'ssh', host: '127.0.0.1', port: 22 }, { host: 't', port: 22 }), /not a SOCKS5\/HTTP proxy/)
  await rejectsWith(dialThroughProxy({ host: '127.0.0.1', port: 22 }, { host: 't', port: 22 }), /not a SOCKS5\/HTTP proxy/)
  await rejectsWith(dialThroughProxy({ type: 'socks5', host: '127.0.0.1', port: 1080 }, { host: '', port: 22 }), /no target host/)
})

// ── SOCKS5 ───────────────────────────────────────────────────────────────────

test('SOCKS5 no-auth: the target NAME is sent unresolved and the tunnel carries bytes', async (t) => {
  const proxy = await startSocks5().listen()
  t.after(() => proxy.close())
  const socket = await dialThroughProxy(
    { type: 'socks5', host: '127.0.0.1', port: proxy.port },
    { host: 'target.internal', port: 22 },
  )
  t.after(() => socket.destroy())

  const record = proxy.records[0]
  assert.equal(record.greetingVersion, 0x05)
  assert.ok(record.methods.includes(0x00), 'no credentials configured, so no-auth must be offered')
  assert.equal(record.authMethod, 0x00)
  assert.equal(record.command, 0x01, 'CONNECT')
  assert.equal(record.atyp, 0x03, 'a host behind a proxy is usually resolved by the POWER side')
  assert.equal(record.host, 'target.internal')
  assert.equal(record.port, 22)

  const echoed = await echoRoundTrip(socket, 'SSH-2.0-probe\r\n')
  assert.equal(echoed.toString('utf8'), 'SSH-2.0-probe\r\n')
})

test('SOCKS5 no-auth: an IPv4 literal goes out as ATYP 0x01 with the right port', async (t) => {
  const proxy = await startSocks5().listen()
  t.after(() => proxy.close())
  const socket = await dialThroughProxy(
    { type: 'socks5', host: '127.0.0.1', port: proxy.port },
    { host: '10.1.2.3', port: 2200 },
  )
  t.after(() => socket.destroy())

  const record = proxy.records[0]
  assert.equal(record.atyp, 0x01)
  assert.equal(record.host, '10.1.2.3')
  assert.equal(record.port, 2200)
  assert.equal((await echoRoundTrip(socket, 'ping')).toString('utf8'), 'ping')
})

test('SOCKS5 no-auth: an IPv6 literal goes out as ATYP 0x04, and a missing port means 22', async (t) => {
  const proxy = await startSocks5().listen()
  t.after(() => proxy.close())
  const socket = await dialThroughProxy(
    { type: 'socks5', host: '127.0.0.1', port: proxy.port },
    { host: '::1' },
  )
  t.after(() => socket.destroy())

  const record = proxy.records[0]
  assert.equal(record.atyp, 0x04)
  assert.deepEqual([...record.addr], [...ipv6ToBuffer('::1')], 'all 16 IPv6 bytes, not a name')
  assert.equal(record.port, 22, 'a target without a port is SSH')
  assert.equal((await echoRoundTrip(socket, 'v6')).toString('utf8'), 'v6')
})

test('SOCKS5: the socket is handed over PAUSED, so a banner sent before ssh2 attaches survives', async (t) => {
  const banner = 'SSH-2.0-OpenSSH_9.7 early-banner\r\n'
  const proxy = await startSocks5({ banner }).listen()
  t.after(() => proxy.close())
  const socket = await dialThroughProxy(
    { type: 'socks5', host: '127.0.0.1', port: proxy.port },
    { host: 'target.internal', port: 22 },
  )
  t.after(() => socket.destroy())

  // An SSH server may speak first, and it speaks into the window between the
  // handshake reply and ssh2's own listeners. The pause is what keeps those
  // bytes buffered instead of emitted to nobody; ssh2 resumes in onConnect.
  assert.equal(socket.isPaused(), true, 'the hand-off is paused on purpose')

  const received = await readTunnel(socket, Buffer.byteLength(banner))
  assert.equal(received.toString('utf8'), banner, 'not one byte of the early banner is lost')
  // ...and the tunnel is a normal tunnel afterwards.
  assert.equal((await echoRoundTrip(socket, 'after-banner')).toString('utf8'), 'after-banner')
})

test('SOCKS5 username/password: RFC 1929 is spoken correctly and the tunnel works', async (t) => {
  const proxy = await startSocks5({
    auth: 'password',
    credentials: { username: 'alice', password: 's3cret' },
  }).listen()
  t.after(() => proxy.close())
  const socket = await dialThroughProxy(
    { type: 'socks5', host: '127.0.0.1', port: proxy.port, username: 'alice', password: 's3cret' },
    { host: 'target.internal', port: 22 },
  )
  t.after(() => socket.destroy())

  const record = proxy.records[0]
  assert.deepEqual(record.methods, [0x00, 0x02], 'both methods are offered when credentials exist')
  assert.equal(record.authMethod, 0x02)
  assert.equal(record.authVersion, 0x01, 'RFC 1929 version byte')
  assert.equal(record.username, 'alice')
  assert.equal(record.host, 'target.internal')
  assert.equal((await echoRoundTrip(socket, 'authenticated')).toString('utf8'), 'authenticated')
})

test('SOCKS5 username/password: a wrong password is reported as rejected', async (t) => {
  const proxy = await startSocks5({
    auth: 'password',
    credentials: { username: 'alice', password: 's3cret' },
  }).listen()
  t.after(() => proxy.close())

  await rejectsWith(
    dialThroughProxy(
      { type: 'socks5', host: '127.0.0.1', port: proxy.port, username: 'alice', password: 'wrong' },
      { host: 'target.internal', port: 22 },
    ),
    /rejected/,
  )
  assert.equal(proxy.records[0].authVersion, 0x01)
})

test('SOCKS5: a proxy that demands auth and is given no credentials says so', async (t) => {
  const proxy = await startSocks5({ auth: 'reject-all' }).listen()
  t.after(() => proxy.close())

  await rejectsWith(
    dialThroughProxy({ type: 'socks5', host: '127.0.0.1', port: proxy.port }, { host: 'target.internal', port: 22 }),
    /requires authentication/,
  )
  assert.equal(proxy.records[0].authMethod, 0xff)
})

test('SOCKS5: REP 0x05 names both the refusal and the target', async (t) => {
  const proxy = await startSocks5({ reply: 0x05 }).listen()
  t.after(() => proxy.close())

  await assert.rejects(
    dialThroughProxy(
      { type: 'socks5', host: '127.0.0.1', port: proxy.port },
      { host: 'blocked.example', port: 22 },
    ),
    (err) => {
      assert.match(String(err.message), /refused CONNECT to blocked\.example:22/)
      assert.match(String(err.message), /connection refused/)
      return true
    },
  )
})

test('a proxy that is not listening reports "unreachable", not a hang', async () => {
  const port = await closedPort()
  await rejectsWith(
    dialThroughProxy({ type: 'socks5', host: '127.0.0.1', port }, { host: 'target.internal', port: 22, timeoutMs: 2000 }),
    /unreachable/,
  )
})

// ── HTTP CONNECT ─────────────────────────────────────────────────────────────

test('HTTP CONNECT: request line and Host are correct and the tunnel carries bytes', async (t) => {
  const proxy = await startHttpConnect().listen()
  t.after(() => proxy.close())
  const socket = await dialThroughProxy(
    { type: 'http', host: '127.0.0.1', port: proxy.port },
    { host: 'target.internal', port: 22 },
  )
  t.after(() => socket.destroy())

  const request = proxy.requests[0]
  assert.equal(request.requestLine, 'CONNECT target.internal:22 HTTP/1.1')
  assert.equal(request.headers.host, 'target.internal:22')
  assert.equal(request.headers['proxy-authorization'], undefined, 'no credentials configured, none sent')

  assert.equal((await echoRoundTrip(socket, 'tunnel-bytes')).toString('utf8'), 'tunnel-bytes')
})

test('HTTP CONNECT: Basic credentials are base64(user:password), decoded exactly', async (t) => {
  const proxy = await startHttpConnect({ requireAuth: 'bob:hunter2' }).listen()
  t.after(() => proxy.close())
  const socket = await dialThroughProxy(
    { type: 'http', host: '127.0.0.1', port: proxy.port, username: 'bob', password: 'hunter2' },
    { host: 'target.internal', port: 22 },
  )
  t.after(() => socket.destroy())

  const header = proxy.requests[0].headers['proxy-authorization']
  assert.match(header, /^Basic /)
  assert.equal(Buffer.from(header.slice('Basic '.length), 'base64').toString('utf8'), 'bob:hunter2')
  assert.equal((await echoRoundTrip(socket, 'authed-tunnel')).toString('utf8'), 'authed-tunnel')
})

test('HTTP CONNECT: 407 is reported as "requires authentication"', async (t) => {
  const proxy = await startHttpConnect({ status: 407 }).listen()
  t.after(() => proxy.close())

  await rejectsWith(
    dialThroughProxy({ type: 'http', host: '127.0.0.1', port: proxy.port }, { host: 'target.internal', port: 22 }),
    /requires authentication/,
  )
})

test('HTTP CONNECT: any other non-2xx is a refusal that names the target', async (t) => {
  const proxy = await startHttpConnect({ status: 403 }).listen()
  t.after(() => proxy.close())

  await assert.rejects(
    dialThroughProxy({ type: 'http', host: '127.0.0.1', port: proxy.port }, { host: 'target.internal', port: 22 }),
    (err) => {
      assert.match(String(err.message), /refused CONNECT to target\.internal:22/)
      assert.match(String(err.message), /403/)
      return true
    },
  )
})

// ── timeout ──────────────────────────────────────────────────────────────────

test('a proxy that accepts and then says nothing times out instead of hanging', async (t) => {
  const accepted = new Set()
  const silent = net.createServer((socket) => {
    socket.on('error', () => { /* torn down by the client */ })
    accepted.add(socket)
  })
  const port = await new Promise((resolve) => silent.listen(0, '127.0.0.1', () => resolve(silent.address().port)))
  t.after(async () => {
    for (const socket of accepted) {
      try { socket.destroy() } catch { /* already gone */ }
    }
    await new Promise((resolve) => silent.close(() => resolve()))
  })

  const started = Date.now()
  await rejectsWith(
    dialThroughProxy({ type: 'socks5', host: '127.0.0.1', port }, { host: 'target.internal', port: 22, timeoutMs: 150 }),
    /timed out/,
  )
  assert.ok(Date.now() - started < 5000, 'the handshake deadline, not an eventual socket close, ended the wait')
})

// ── system-OpenSSH backend ───────────────────────────────────────────────────

test('openssh: a SOCKS5 proxy becomes ProxyCommand=, never a jump host', { skip: noNodeSkip }, () => {
  const args = baseSshArgs({
    host: 'target.internal',
    proxy: {
      type: 'socks5', host: '127.0.0.1', port: 7897,
      username: 'alice', password: 'topsecret-proxy-password',
    },
  })
  const at = args.findIndex((arg) => arg.startsWith('ProxyCommand='))
  assert.ok(at > 0, 'the ProxyCommand option is present')
  assert.equal(args[at - 1], '-o', 'and is passed as `-o ProxyCommand=...`')
  assert.match(args[at], /proxy-connect\.js/)
  assert.match(args[at], /%h %p$/, 'ssh expands the destination into the bridge argv')
  assert.ok(!args.includes('-J'), 'a SOCKS5 proxy is NOT a jump host: -J cannot speak SOCKS5')
  assert.ok(!args.join(' ').includes('topsecret-proxy-password'), 'the proxy password travels in the env, not in argv')
})

test('openssh: an SSH jump host uses an ssh -W ProxyCommand, never the network proxy bridge', () => {
  const jump = baseSshArgs({ host: 'target.internal', proxy: { host: 'jump.example', username: 'edge', port: 2222 } })
  // Upstream #351 replaced -J with an explicit ProxyCommand so the inner ssh -W
  // inherits host-key/auth options. Keep that, and never confuse it with the
  // SOCKS5/HTTP network-proxy bridge.
  assert.ok(!jump.includes('-J'))
  const jumpPc = jump.filter((arg) => arg.startsWith('ProxyCommand='))
  assert.equal(jumpPc.length, 1, 'exactly one ProxyCommand option')
  assert.match(jumpPc[0], /^ProxyCommand=ssh -W %h:%p /)
  assert.ok(jumpPc[0].includes('edge@jump.example'), 'user and jump host reach ssh -W')
  assert.ok(jumpPc[0].includes('2222'), 'non-default jump port reaches ssh')
  assert.ok(!jumpPc[0].includes('proxy-connect.js'), 'jump host does not use the network proxy bridge')

  const plainJump = baseSshArgs({ host: 'target.internal', proxy: { type: 'ssh', host: 'jump.example' } })
  assert.ok(!plainJump.includes('-J'))
  const plainPc = plainJump.filter((arg) => arg.startsWith('ProxyCommand='))
  assert.equal(plainPc.length, 1)
  assert.ok(plainPc[0].includes('jump.example'), 'the default port 22 is implied, not spelled out')
  assert.ok(!plainPc[0].includes('-p 22 '), 'the default port 22 is not passed with -p')
  assert.ok(!plainPc[0].includes('proxy-connect.js'))

  // No proxy at all: neither form appears.
  const direct = baseSshArgs({ host: 'target.internal' })
  assert.ok(!direct.includes('-J'))
  assert.ok(!direct.some((arg) => arg.startsWith('ProxyCommand=')))
})

test('connectTargetFor / applyConnectTarget: a machine network proxy survives alias folding, unless ProxyCommand owns the dial', () => {
  const eff = {
    host: 'real.example', port: 2222, username: 'dev',
    sshAlias: 'myalias', sshConfigName: 'myalias', sshConfigMatched: true,
    backend: 'openssh',
    proxy: { type: 'socks5', host: '127.0.0.1', port: 7897 },
  }
  const t = connectTargetFor(eff)
  assert.equal(t.aliasNative, true)
  assert.equal(t.host, 'myalias')
  assert.equal(t.proxy && t.proxy.type, 'socks5')

  const cfg = { host: 'real.example', port: 2222, proxy: undefined }
  applyConnectTarget(cfg, eff)
  assert.equal(cfg.host, 'myalias')
  assert.equal(cfg.proxy && cfg.proxy.host, '127.0.0.1')

  // ~/.ssh/config ProxyCommand hosts must run their own command in system ssh.
  assert.equal(connectTargetFor({ ...eff, requiresSystemSsh: true }).proxy, undefined)
})

test('proxyEnv: the descriptor travels in DSH_REMOTE_PROXY_SPEC, jump hosts do not', () => {
  const env = proxyEnv({
    proxy: { type: 'socks5', host: '127.0.0.1', port: 7897, username: 'alice', password: 'pw' },
    connectTimeoutMs: 4000,
  })
  assert.deepEqual(JSON.parse(env.DSH_REMOTE_PROXY_SPEC), {
    type: 'socks5', host: '127.0.0.1', port: 7897, username: 'alice', password: 'pw',
  })
  assert.equal(env.DSH_REMOTE_PROXY_TIMEOUT_MS, '4000')

  // The default timeout matches the dialler's own default.
  const http = proxyEnv({ proxy: { type: 'http', host: 'proxy.corp' } })
  assert.equal(JSON.parse(http.DSH_REMOTE_PROXY_SPEC).port, 8080)
  assert.equal(http.DSH_REMOTE_PROXY_TIMEOUT_MS, '15000')

  assert.equal(proxyEnv({ proxy: { host: 'bastion' } }), null, 'a jump host travels on argv (-J), not in the env')
  assert.equal(proxyEnv({}), null)
  assert.equal(proxyEnv(null), null)
})

test('sshSpawnEnv: without a secret it still carries PATH and the proxy env', () => {
  const env = sshSpawnEnv({ proxy: { type: 'socks5', host: '127.0.0.1', port: 7897 } }, '')
  assert.equal(pathEntry(env), pathEntry(process.env), 'ssh must still find its binary and helpers')
  assert.ok(env.DSH_REMOTE_PROXY_SPEC)
  assert.equal(JSON.parse(env.DSH_REMOTE_PROXY_SPEC).type, 'socks5')
  assert.equal(env.DSH_REMOTE_SSH_SECRET, undefined, 'no secret configured, nothing to hand the askpass helper')

  // A jump host needs no env carrier at all — but PATH survives anyway.
  const jump = sshSpawnEnv({ proxy: { host: 'bastion' } }, '')
  assert.equal(pathEntry(jump), pathEntry(process.env))
  assert.equal(jump.DSH_REMOTE_PROXY_SPEC, undefined)
})

test('sshSpawnEnv: the askpass secret and the proxy carrier do not overwrite each other', () => {
  const env = sshSpawnEnv({ proxy: { type: 'http', host: 'proxy.corp', port: 3128 } }, 'hunter2')
  assert.equal(env.DSH_REMOTE_SSH_SECRET, 'hunter2')
  assert.equal(env.SSH_ASKPASS_REQUIRE, 'force')
  assert.ok(env.SSH_ASKPASS, 'the helper exists for the child to run')
  assert.equal(JSON.parse(env.DSH_REMOTE_PROXY_SPEC).type, 'http', 'both carriers arrive in ONE environment')
  assert.equal(pathEntry(env), pathEntry(process.env))
})

// ── the ProxyCommand itself ──────────────────────────────────────────────────

test('proxy-connect.js is the tunnel ssh sees: argv in, stdio through, proxy handshake done', async (t) => {
  const proxy = await startSocks5().listen()
  t.after(() => proxy.close())

  const script = fileURLToPath(new URL('../lib/proxy-connect.js', import.meta.url))
  assert.ok(existsSync(script), 'the ProxyCommand target must exist next to proxy-agent.js')

  const child = spawn(process.execPath, [script, 'target.internal', '22'], {
    env: {
      ...process.env,
      DSH_REMOTE_PROXY_SPEC: JSON.stringify({ type: 'socks5', host: '127.0.0.1', port: proxy.port, username: '', password: '' }),
      DSH_REMOTE_PROXY_TIMEOUT_MS: '5000',
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  t.after(() => { try { child.kill() } catch { /* already gone */ } })

  let stderr = ''
  child.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8') })
  const want = Buffer.from('banner-through-stdin', 'utf8')
  const echoed = await new Promise((resolve, reject) => {
    let out = Buffer.alloc(0)
    let settled = false
    const timer = setTimeout(() => finish(new Error(`proxy-connect.js wrote no tunnel bytes; stderr: ${stderr}`)), 10000)
    const finish = (err, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (err) reject(err)
      else resolve(value)
    }
    child.stdout.on('data', (chunk) => {
      out = Buffer.concat([out, chunk])
      if (out.length >= want.length) finish(null, out)
    })
    child.on('error', (err) => finish(err))
    child.on('exit', (code) => finish(new Error(`proxy-connect.js exited early (${code}); stderr: ${stderr}`)))
    child.stdin.write(want)
  })

  assert.equal(echoed.subarray(0, want.length).toString('utf8'), 'banner-through-stdin')
  const record = proxy.records[0]
  assert.equal(record.command, 0x01)
  assert.equal(record.host, 'target.internal', 'argv[2] is the host ssh expanded from %h')
  assert.equal(record.port, 22, 'argv[3] is the port ssh expanded from %p')
})

test('proxy-connect.js without a descriptor fails loudly instead of hanging ssh', async () => {
  const script = fileURLToPath(new URL('../lib/proxy-connect.js', import.meta.url))
  const child = spawn(process.execPath, [script, 'target.internal', '22'], {
    env: { ...process.env, DSH_REMOTE_PROXY_SPEC: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stderr = ''
  child.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8') })
  const code = await new Promise((resolve) => child.on('exit', (exitCode) => resolve(exitCode)))
  assert.equal(code, 1, 'a ProxyCommand that cannot work must exit, or ssh waits forever')
  assert.match(stderr, /DSH_REMOTE_PROXY_SPEC is missing/)
})
