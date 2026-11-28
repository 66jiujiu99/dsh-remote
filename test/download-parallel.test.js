// GET /dsh-remote/download over a handle-keeping SFTP surface (window reads).
//
// A download used to cost one `readPartial` per 1 MiB, and `readPartial` opens,
// reads and closes the file every time — a full round trip per block, which on a
// 224 ms proxy chain capped browser downloads at 0.3–0.44 MB/s. The window
// implementation opens ONE handle and keeps parallel positional reads in flight.
// These tests pin what makes that safe rather than fast:
//   • real concurrency in flight (a serial loop would pass every byte check),
//   • chunks handed over strictly in offset order,
//   • short reads joined inside the chunk they belong to,
//   • a failed read rejecting the download AND closing the handle,
//   • the unchanged verifySize rule (a file shorter than stat promised fails),
//   • and the handle never leaked when the client walks away.
import test from 'node:test'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { Readable, Writable } from 'node:stream'
import { createFsRoutes } from '../lib/routes-fs.js'
import { buildSftpSurface } from '../lib/sftp-surface.js'
import { connectionRoute } from '../lib/http-transport.js'

// Must track DOWNLOAD_CHUNK in lib/routes-fs.js: it is the block size the window
// asks the server for, so every offset assertion below is expressed in it.
// (128 KiB, not 512: measured 5.22 vs 1.81 MB/s on the 224 ms proxy chain,
// because a block above ssh2's max-read-length becomes several serial sub-reads.)
const CHUNK = 128 * 1024

// Content depends only on the ABSOLUTE offset, so a chunk read at the wrong
// offset — or a short read joined at the wrong place — shows up as a byte
// mismatch instead of silently shifting the file.
const byteAt = (i) => i % 251
function pattern(offset, length) {
  const buf = Buffer.alloc(length)
  for (let i = 0; i < length; i++) buf[i] = byteAt(offset + i)
  return buf
}
function expectedBody(size) {
  const buf = Buffer.alloc(size)
  for (let i = 0; i < size; i++) buf[i] = byteAt(i)
  return buf
}

function downloadRoute(sftp) {
  const routes = createFsRoutes({
    resolveRequestBinding: async () => ({ local: true, pool: { sftp: async () => sftp } }),
    sendJson(_res, _status, body) { assert.fail(`unexpected JSON reply: ${body && body.error}`) },
    config: { maxFileBytes: 0 },
  })
  return routes.find((r) => r.path === '/dsh-remote/download')
}

// Desktop carrier: the handler is driven through `res.stream(...)`, so the body
// is a ReadableStream whose cancellation has to finish the generator.
async function fetchDownload(sftp, signal) {
  const route = connectionRoute(downloadRoute(sftp))
  const url = new URL('dsh-app://app' + route.path)
  url.searchParams.set('path', '/fixture.bin')
  return route.fetch(new Request(url, signal ? { signal } : undefined))
}

// Web carrier: the handler writes each block into `res` itself. That is the only
// path where the CHUNK BOUNDARIES are observable (a Response body merges them),
// which is what proves short reads were joined rather than passed through.
async function webDownload(sftp) {
  const route = downloadRoute(sftp)
  const writes = []
  const res = new Writable({
    write(chunk, _enc, cb) { writes.push(Buffer.from(chunk)); cb() },
  })
  res.statusCode = 0
  res.headers = {}
  res.setHeader = (k, v) => { res.headers[String(k).toLowerCase()] = String(v) }
  const req = Readable.from([])
  req.method = 'GET'
  req.url = '/dsh-remote/download?path=' + encodeURIComponent('/fixture.bin')
  req.headers = { host: '127.0.0.1:3080' }
  const finished = once(res, 'finish')
  await route.handler(req, res)
  await finished
  return { res, writes, body: Buffer.concat(writes) }
}

test('one open, a parallel window of reads, chunks yielded in offset order', async () => {
  const size = 20 * CHUNK
  const reads = []
  let inFlight = 0
  let maxInFlight = 0
  let opens = 0
  let closes = 0
  const sftp = {
    stat: async () => ({ size }),
    async openRead(p) {
      opens++
      assert.equal(p, '/fixture.bin', 'the requested path reaches the handle read verbatim')
      return Buffer.from('H1')
    },
    async readAt(handle, offset, length) {
      assert.equal(String(handle), 'H1', 'every read uses the handle the download opened')
      reads.push({ offset, length })
      inFlight++
      maxInFlight = Math.max(maxInFlight, inFlight)
      await new Promise((resolve) => setTimeout(resolve, 1))
      inFlight--
      return pattern(offset, length)
    },
    async closeHandle() { closes++ },
  }
  const res = await fetchDownload(sftp)
  assert.equal(res.status, 200)
  const body = Buffer.from(await res.arrayBuffer())
  assert.equal(body.length, size)
  assert.ok(body.equals(expectedBody(size)), 'the browser must receive the file byte-for-byte')
  assert.ok(maxInFlight >= 8, `expected a parallel window, saw at most ${maxInFlight} read(s) in flight`)
  assert.ok(maxInFlight <= 16, `the window must stay bounded, saw ${maxInFlight} in flight`)
  assert.equal(opens, 1, 'a download opens the file once, not once per chunk')
  assert.equal(closes, 1, 'the handle is closed exactly once at the end')
  assert.deepEqual(
    reads.map((r) => r.offset),
    [...Array(size / CHUNK).keys()].map((i) => i * CHUNK),
    'reads are issued over consecutive chunk offsets starting at zero',
  )
  assert.ok(reads.every((r) => r.length === CHUNK), 'a full file asks for whole chunks')
})

test('short reads are joined so each block reaches the response whole', async () => {
  const SHORT = 32 * 1024
  const size = 3 * CHUNK + 100
  const calls = []
  let closes = 0
  const sftp = {
    stat: async () => ({ size }),
    async openRead() { return Buffer.from('H1') },
    async readAt(_handle, offset, length) {
      const want = Math.min(length, SHORT)
      const n = Math.max(Math.min(want, size - offset), 0)
      calls.push({ offset, length, n })
      return n > 0 ? pattern(offset, n) : Buffer.alloc(0)
    },
    async closeHandle() { closes++ },
  }
  const { res, writes, body } = await webDownload(sftp)
  assert.equal(res.statusCode, 200)
  assert.equal(res.headers['content-length'], String(size))
  assert.deepEqual(
    writes.map((b) => b.length),
    [CHUNK, CHUNK, CHUNK, 100],
    'a server capping READ at 32 KiB must not change the delivered block size',
  )
  assert.ok(body.equals(expectedBody(size)), 'joined short reads keep every byte at its own offset')
  assert.equal(closes, 1)
  assert.equal(calls.length, 3 * (CHUNK / SHORT) + 1, 'each full chunk needs one read per short piece')
  // The window launches every chunk's first piece up front, so group by chunk:
  // inside one chunk the pieces must tile it exactly, with no gap and no overlap.
  for (let k = 0; k <= Math.floor((size - 1) / CHUNK); k++) {
    const base = k * CHUNK
    const limit = Math.min(base + CHUNK, size)
    const pieces = calls.filter((c) => c.offset >= base && c.offset < limit)
    let cursor = base
    for (const piece of pieces) {
      assert.equal(piece.offset, cursor, 'a follow-up read must continue exactly where the previous short read stopped')
      assert.ok(piece.n > 0 && piece.n <= SHORT, 'a piece never exceeds the server cap')
      cursor += piece.n
    }
    assert.equal(cursor, limit, `chunk ${k} must be read all the way to its end`)
    assert.equal(pieces.length, Math.ceil((limit - base) / SHORT), `chunk ${k} needs one read per short piece`)
  }
})

test('a failing read rejects the download and still closes the handle', async () => {
  const size = 8 * CHUNK
  const failure = new Error('fixture SFTP read failed')
  const reads = []
  let closes = 0
  const sftp = {
    stat: async () => ({ size }),
    async openRead() { return Buffer.from('H1') },
    async readAt(_handle, offset, length) {
      reads.push(offset)
      if (offset === 2 * CHUNK) throw failure
      return pattern(offset, length)
    },
    async closeHandle() { closes++ },
  }
  const res = await fetchDownload(sftp)
  assert.equal(res.status, 200, 'headers were already sent when the read failed')
  const reader = res.body.getReader()
  assert.equal((await reader.read()).value.length, CHUNK, 'chunk 0 arrives before the broken one')
  assert.equal((await reader.read()).value.length, CHUNK)
  await assert.rejects(reader.read(), failure, 'the read error must reach the downloader')
  assert.equal(closes, 1, 'a failed download must not leak its handle')
})

test('verifySize still fails a file that ends before the stat size', async () => {
  const size = 4 * CHUNK
  const available = 2 * CHUNK + 300
  let closes = 0
  const sftp = {
    stat: async () => ({ size }),
    openRead: async () => Buffer.from('H1'),
    async readAt(_handle, offset, length) {
      const n = Math.max(Math.min(length, available - offset), 0)
      return n > 0 ? pattern(offset, n) : Buffer.alloc(0)
    },
    async closeHandle() { closes++ },
  }
  const res = await fetchDownload(sftp)
  const reader = res.body.getReader()
  const received = []
  await assert.rejects(async () => {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      received.push(Buffer.from(value))
    }
  }, /file size changed during download/)
  assert.equal(Buffer.concat(received).length, available, 'only the bytes that exist are sent')
  assert.equal(closes, 1, 'the premature end must still close the handle')
})

test('an empty file streams nothing and opens no handle', async () => {
  let opens = 0
  const sftp = {
    stat: async () => ({ size: 0 }),
    async openRead() { opens++; return Buffer.from('H1') },
    async readAt() { throw new Error('no read is expected for an empty file') },
    async closeHandle() { throw new Error('there is no handle to close') },
  }
  const { res, body } = await webDownload(sftp)
  assert.equal(res.statusCode, 200)
  assert.equal(res.headers['content-length'], '0')
  assert.equal(body.length, 0)
  assert.equal(opens, 0, 'a zero-byte file needs no handle at all')
})

test('a client that cancels stops further reads and closes the handle', async () => {
  const size = 40 * CHUNK
  const reads = []
  let closes = 0
  const sftp = {
    stat: async () => ({ size }),
    openRead: async () => Buffer.from('H1'),
    async readAt(_handle, offset, length) {
      reads.push(offset)
      await new Promise((resolve) => setTimeout(resolve, 2))
      return pattern(offset, length)
    },
    async closeHandle() { closes++ },
  }
  const res = await fetchDownload(sftp)
  const reader = res.body.getReader()
  assert.equal((await reader.read()).value.length, CHUNK)
  const launched = reads.length
  assert.ok(launched >= 8, 'the window must already be filling while the first chunk is handed over')
  await reader.cancel()
  assert.equal(closes, 1, 'walking away must close the handle, not wait for the rest of the file')
  await new Promise((resolve) => setTimeout(resolve, 25))
  assert.equal(reads.length, launched, 'no read may start after the client left')
})

// The surface itself, not a fake of it: the routes tests above would keep passing
// even if openRead/readAt/closeHandle were wired to the wrong ssh2 arguments.
test('the surface wires openRead/readAt/closeHandle onto one ssh2 handle', async () => {
  const calls = []
  const channel = {
    open(p, flags, cb) {
      calls.push(['open', p, flags])
      cb(null, Buffer.from('H1'))
    },
    // Answers SHORT, the way a server capping its READ size does.
    read(handle, buf, off, len, position, cb) {
      calls.push(['read', String(handle), position, len])
      const n = Math.min(len, 7)
      pattern(position, n).copy(buf, off)
      cb(null, n, buf.subarray(off, off + n))
    },
    close(handle, cb) {
      calls.push(['close', String(handle)])
      cb(null)
    },
  }
  const sftp = buildSftpSurface(channel, { commandTimeoutMs: 1000 })
  const handle = await sftp.openRead('/remote/x.bin')
  const buf = await sftp.readAt(handle, 100, 32)
  assert.equal(buf.length, 7, 'a short answer is handed back as-is, never padded to the request')
  assert.ok(buf.equals(pattern(100, 7)), 'the bytes are the ones at that offset')
  await sftp.closeHandle(handle)
  assert.deepEqual(calls, [
    ['open', '/remote/x.bin', 'r'],
    ['read', 'H1', 100, 32],
    ['close', 'H1'],
  ])
})

test('a hung handle read times out and every later call fails fast', async () => {
  const channel = {
    open() { /* never answers */ },
    read() { /* never answers */ },
    close() { /* never answers */ },
  }
  const sftp = buildSftpSurface(channel, { commandTimeoutMs: 30 })
  // openRead itself never answers here, so the timeout is the only way out.
  await assert.rejects(sftp.openRead('/remote/x.bin'), /timed out/)
  // Dead channel: the next call must say so immediately, not wait another timeout.
  const started = Date.now()
  await assert.rejects(sftp.openRead('/remote/x.bin'), /channel closed/)
  await assert.rejects(sftp.readAt(Buffer.from('H1'), 0, 10), /channel closed/)
  await assert.rejects(sftp.closeHandle(Buffer.from('H1')), /channel closed/)
  assert.ok(Date.now() - started < 1000, 'a dead channel fails fast instead of waiting out the timeout')
})
