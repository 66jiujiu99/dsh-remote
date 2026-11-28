// dsh-remote — `ProxyCommand` bridge for the system-OpenSSH backend.
//
// The openssh backend delegates the transport to the LOCAL `ssh`, so the only
// way to make it reach a SOCKS5/HTTP proxied host is `-o ProxyCommand=...`.
// This file is that command: ssh starts it, expands %h/%p into argv, and pipes
// the SSH byte stream through our stdin/stdout. The proxy descriptor arrives in
// DSH_REMOTE_PROXY_SPEC (JSON) rather than on the command line, because a
// command line is readable from any process list and may carry a password.
//
// Invoked as:
//   <node> proxy-connect.js <host> <port>
//
// It is the stdin/stdout twin of lib/proxy-agent.js's dialThroughProxy(), so a
// fix to either handshake applies to both backends.

import { dialThroughProxy } from './proxy-agent.js'

function fail(message) {
  try {
    process.stderr.write(`dsh-remote proxy: ${message}\n`)
  } catch { /* stderr may be gone */ }
  process.exit(1)
}

const host = String(process.argv[2] || '')
const port = Number(process.argv[3]) || 22
if (!host) fail('usage: proxy-connect.js <host> <port>')

const raw = String(process.env.DSH_REMOTE_PROXY_SPEC || '').trim()
if (!raw) fail('DSH_REMOTE_PROXY_SPEC is missing — the ProxyCommand was not launched by dsh-remote')

let spec
try {
  spec = JSON.parse(raw)
} catch (err) {
  fail(`invalid DSH_REMOTE_PROXY_SPEC: ${err && err.message}`)
}

const timeoutMs = Number(process.env.DSH_REMOTE_PROXY_TIMEOUT_MS) || 15000

let socket
try {
  socket = await dialThroughProxy(spec, { host, port, timeoutMs })
} catch (err) {
  fail(String((err && err.message) || err))
}

// From here on the child IS the tunnel: stdin is what ssh wants to send to the
// remote, stdout is what the remote sends back.
socket.on('error', (err) => {
  fail(String((err && err.message) || err))
})
socket.on('close', () => {
  // The remote side is gone: end stdout so ssh sees EOF on the proxy channel,
  // then exit. A hung child would leave ssh waiting on a dead tunnel.
  try { process.stdout.end() } catch { /* already closed */ }
  process.exit(0)
})
process.stdin.on('error', () => { try { socket.destroy() } catch { /* gone */ } })
process.stdin.on('end', () => { try { socket.end() } catch { /* gone */ } })
// ssh closing the channel makes the NEXT stdout write fail with EPIPE; an
// unhandled 'error' on stdout would turn a clean tunnel end into a crash dump.
process.stdout.on('error', () => { try { socket.destroy() } catch { /* gone */ } process.exit(0) })

process.stdin.pipe(socket)
socket.pipe(process.stdout)