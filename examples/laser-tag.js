// Laser Tag example using pn532.js
// - Continuously polls for ISO14443A/Mifare tags
// - Extracts UID, maps to a player roll number
// - Debounces rapid re-reads of the same tag
// - Tracks a simple score per player
// - Logs "Player <roll_number> hit" in real time
// - Handles device errors and performs cleanup on exit

import Pn532 from '../src/Pn532.js'
import Pn532Hf14a from '../src/plugin/Hf14a.js'
import HexMockAdapter from '../src/plugin/HexMockAdapter.js'
import { promises as fs } from 'node:fs'

// Configuration (override via env vars)
const SERIAL_PATH = process.env.SERIAL_PATH || '' // e.g., 'COM3' on Windows, '/dev/ttyUSB0' on Linux, '/dev/tty.usbserial-xxx' on macOS
const USE_MOCK = process.env.USE_MOCK === '1' || SERIAL_PATH.toLowerCase() === 'mock'
const DEBOUNCE_MS = Number(process.env.DEBOUNCE_MS || 800) // minimum time between hits from the same tag
const POLL_TIMEOUT_MS = Number(process.env.POLL_TIMEOUT_MS || 150) // per-iteration poll timeout
const POINTS_PER_HIT = Number(process.env.POINTS_PER_HIT || 1)
const SCOREBOARD_DUMP_MS = Number(process.env.SCOREBOARD_DUMP_MS || 10000) // periodically print scores
const RUN_SECONDS = Number(process.env.RUN_SECONDS || 0) // optional: auto-exit after N seconds (0 = disabled)
const DUMP_PATH = process.env.DUMP_PATH || '' // optional: path to Android NFC Tools dump (.txt) for mock mode

function parseHexBytes (str) {
  // Extract hex byte tokens robustly (handles separators like space, colon, dash)
  const tokens = (str.match(/[0-9a-fA-F]{2}/g) || []).map(t => parseInt(t, 16))
  return new Uint8Array(tokens)
}

async function extractUidsFromDump (path) {
  try {
    const content = await fs.readFile(path, 'utf8')
    const lines = content.split(/\r?\n/)

    // 1) Look for explicit UID line(s): e.g., "UID : 04 A1 B2 C3 D4 E5 F6" or "UID: 9D 44 A3 46"
    const uidMatches = []
    for (const line of lines) {
      const m = line.match(/\bUID\b\s*:?\s*([0-9a-fA-F][0-9a-fA-F](?:[^0-9a-fA-F]+[0-9a-fA-F]{2}){3,9})/)
      if (m) uidMatches.push(parseHexBytes(m[1]))
    }
    if (uidMatches.length) return uidMatches

    // 2) Fallback: find first block 0 line and take first 4~10 bytes as UID
    // Common formats: "Block 0: XX XX ...", "[00] XX XX ..."
    const block0 = lines.find(l => /\b(Block\s*0\b|\b\[0+\]\b)/i.test(l))
    if (block0) {
      const bytes = parseHexBytes(block0)
      if (bytes.length >= 4) return [bytes.slice(0, Math.min(bytes.length, 10))]
    }
  } catch {}
  return []
}

// Simple FNV-1a 32-bit hash for stable roll-number mapping
function fnv1a32 (bytes) {
  let hash = 0x811c9dc5 >>> 0
  for (let i = 0; i < bytes.length; i++) {
    hash ^= bytes[i]
    // 32-bit FNV prime: 16777619
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash >>> 0
}

// Map UID bytes to a numeric roll number (decimal string)
function rollNumberFromUid (uidPacket) {
  // uidPacket is a Packet(Uint8Array). For readability we return a short decimal code derived from FNV-1a.
  const hash = fnv1a32(uidPacket)
  // Keep it within 6 digits to be easy to read aloud; still very low collision chance for small groups
  const roll = (hash % 1000000).toString().padStart(6, '0')
  return roll
}

// Pretty-print a scoreboard sorted by score desc
function printScoreboard (scores) {
  const rows = Array.from(scores.entries()).sort((a, b) => b[1] - a[1])
  if (!rows.length) {
    console.log('[scoreboard] no hits yet')
    return
  }
  const line = rows.map(([roll, score]) => `${roll}:${score}`).join('  ')
  console.log(`[scoreboard] ${line}`)
}

async function main () {
  // Ensure Web Streams are available (Node 18+ usually has them globally)
  if (typeof TransformStream === 'undefined' || typeof WritableStream === 'undefined') {
    const streams = await import('web-streams-polyfill/ponyfill')
    global.TransformStream = streams.TransformStream
    global.WritableStream = streams.WritableStream
    global.ReadableStream = streams.ReadableStream
  }

  const pn532 = new Pn532()

  let adapterName = 'serialport'
  if (USE_MOCK) {
    adapterName = 'mock'
    // Set up mock adapter and pre-program a few responses
    const mock = new HexMockAdapter()
    // 1) Firmware version response for getFirmwareVersion()
    mock.rxHex.push('0000FF06FAD50332010607E800')
    // 2) Use UID(s) from DUMP_PATH if provided; else a default UID
    let uids = []
    if (DUMP_PATH) {
      uids = await extractUidsFromDump(DUMP_PATH)
      if (!uids.length) console.warn(`[warn] Failed to extract UID from DUMP_PATH=${DUMP_PATH}, using default.`)
    }
    if (!uids.length) uids = [new Uint8Array([0x9D, 0x44, 0xA3, 0x46])]

    // Build inListPassiveTarget response(s) for each UID and push multiple cycles
    for (let cycle = 0; cycle < 6; cycle++) {
      for (const uid of uids) {
        const uidlen = uid.length
        if (![4, 7, 10].includes(uidlen)) continue
        // Response payload: D5 4B  nbTg=1  tg=1  ATQA=00 04  SAK=08  UIDLEN  UID...  (no RATS)
        // Frame wrapper added by HexMockAdapter expectations below.
        const payload = [0xD5, 0x4B, 0x01, 0x01, 0x00, 0x04, 0x08, uidlen, ...uid]
        // Wrap into a PN532 normal frame: 0000 FF <LEN> <LCS> <payload...> <DCS> 00
        const len = payload.length + 1 // includes TFI=0xD5 in payload already
        const lcs = (0x100 - len) & 0xFF
        const dcs = (0x100 - (payload.reduce((a, b) => (a + b) & 0xFF, 0))) & 0xFF
        const frame = [0x00, 0x00, 0xFF, len, lcs, ...payload, dcs, 0x00]
        mock.rxHex.push(Buffer.from(frame).toString('hex'))
      }
    }
    await pn532.use(mock)
  } else {
    if (!SERIAL_PATH) throw new Error('env.SERIAL_PATH is not defined. Example: set SERIAL_PATH=COM3 or set USE_MOCK=1')
    // Dynamically import the serialport adapter only when needed to avoid requiring native deps in mock mode
    const { default: Pn532SerialPortAdapter } = await import('../src/plugin/SerialPortAdapter.js')
    await pn532.use(new Pn532SerialPortAdapter(), { path: SERIAL_PATH })
  }
  await pn532.use(new Pn532Hf14a())

  // Scores and debounce tracking
  const scores = new Map() // rollNumber -> score
  const lastSeenAt = new Map() // uidHex -> timestamp

  // Graceful shutdown
  let running = true
  const shutdown = async () => {
    if (!running) return
    running = false
    console.log('\n[shutdown] cleaning up...')
    try { await pn532?.$adapter?.disconnect?.() } catch {}
    console.log('[shutdown] done')
  }
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)

  // Optional: show firmware info once
  try {
    const fw = await pn532.getFirmwareVersion()
    console.log(`[device] firmware=${fw.firmware}, ic=${fw.ic}, A=${fw.iso14443a}, B=${fw.iso14443b}, 18092=${fw.iso18092}`)
  } catch (err) {
    console.warn('[warn] failed to read firmware version:', err?.message || err)
  }

  // Periodic scoreboard dump
  let lastScoreboardDump = 0

  console.log(`[loop] starting tag polling (${adapterName} mode)... Press Ctrl+C to stop.`)
  const endAt = RUN_SECONDS > 0 ? Date.now() + RUN_SECONDS * 1000 : 0
  while (running) {
    try {
      // Detect up to 2 Type A targets per poll
      const targets = await pn532.$hf14a.inListPassiveTarget({ maxTg: 2, timeout: POLL_TIMEOUT_MS })
      const now = Date.now()

      for (const t of targets) {
        if (!t?.uid) continue
        const uidHex = t.uid.hex // hex string of UID
        const since = now - (lastSeenAt.get(uidHex) || 0)
        if (since < DEBOUNCE_MS) continue // debounce same tag
        lastSeenAt.set(uidHex, now)

        const roll = rollNumberFromUid(t.uid)
        const newScore = (scores.get(roll) || 0) + POINTS_PER_HIT
        scores.set(roll, newScore)
        console.log(`Player ${roll} hit`)
      }

      // Periodically show the scoreboard
      if (now - lastScoreboardDump >= SCOREBOARD_DUMP_MS) {
        printScoreboard(scores)
        lastScoreboardDump = now
      }
      if (endAt && Date.now() >= endAt) break
    } catch (err) {
      // Expected for no-card case (poll timeout); treat other errors gracefully
      const msg = String(err?.message || err)
      if (/readRespTimeout/i.test(msg)) {
        // No tag detected this cycle — continue polling
      } else if (/device disconnected|SerialPort not supported|Failed to getWriter|port connected/i.test(msg)) {
        console.warn(`[warn] device issue: ${msg}`)
        // brief backoff before retrying; adapter reconnect is handled in the plugin
        await new Promise(r => setTimeout(r, 500))
      } else {
        console.warn('[warn] polling error:', msg)
        await new Promise(r => setTimeout(r, 100))
      }
    }
  }
  await shutdown()
}

// Run with:
//   Windows (cmd.exe):
//     set SERIAL_PATH=COM3 && node examples/laser-tag.js
//   macOS/Linux (bash):
//     SERIAL_PATH=/dev/tty.usbserial-120 node examples/laser-tag.js

main().catch(err => { console.error(err); process.exit(1) })
