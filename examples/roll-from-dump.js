import { promises as fs } from 'node:fs'

function parseHexBytes (str) {
  const tokens = (str.match(/[0-9a-fA-F]{2}/g) || []).map(t => parseInt(t, 16))
  return new Uint8Array(tokens)
}

async function extractUidsFromDump (path) {
  try {
    const content = await fs.readFile(path, 'utf8')
    const lines = content.split(/\r?\n/)

    // 1) Prefer explicit UID lines
    const uidMatches = []
    for (const line of lines) {
      const m = line.match(/\bUID\b\s*:?\s*([0-9a-fA-F][0-9a-fA-F](?:[^0-9a-fA-F]+[0-9a-fA-F]{2}){3,9})/)
      if (m) uidMatches.push(parseHexBytes(m[1]))
    }
    if (uidMatches.length) return uidMatches

    // 2) Fallback to block 0 (various formats: "Block 0", "[00]", or "Addr. 00")
    const block0 = lines.find(l => /\b(Block\s*0\b|\b\[0+\]\b|\bAddr\.\s*0+\b)/i.test(l))
    if (block0) {
      const bytes = parseHexBytes(block0)
      if (bytes.length >= 4) {
        // Prefer explicit UID range hints present in some dump formats
        if (/UID0\s*-\s*UID3/i.test(block0)) return [bytes.slice(0, 4)]
        if (/UID0\s*-\s*UID6/i.test(block0)) return [bytes.slice(0, 7)]
        // Fallback: assume 4-byte UID for Mifare Classic 1K
        return [bytes.slice(0, 4)]
      }
    }
  } catch (err) {
    console.warn('[warn] failed to read dump:', err?.message || err)
  }
  return []
}

function parseBlockIndexFromLine (line) {
  // Supports formats like: "Addr. 01", "Block 1", "[01]"
  const mAddr = line.match(/Addr\.\s*([0-9A-Fa-f]{1,2})\b/)
  if (mAddr) return parseInt(mAddr[1], 16)
  const mBlock = line.match(/Block\s*(\d{1,2})\b/i)
  if (mBlock) return parseInt(mBlock[1], 10)
  const mBracket = line.match(/\[(\d{1,2})\]/)
  if (mBracket) return parseInt(mBracket[1], 10)
  return null
}

async function extractAsciiFromBlock (path, targetBlock = 1) {
  try {
    const content = await fs.readFile(path, 'utf8')
    const lines = content.split(/\r?\n/)
    for (const line of lines) {
      const idx = parseBlockIndexFromLine(line)
      if (idx === targetBlock) {
        const bytes = parseHexBytes(line)
        if (!bytes.length) continue
        // Convert printable ASCII up to first 0x00
        let s = ''
        for (let i = 0; i < bytes.length; i++) {
          const b = bytes[i]
          if (b === 0x00) break
          if (b >= 0x20 && b <= 0x7E) s += String.fromCharCode(b)
        }
        return s.trim()
      }
    }
  } catch (err) {
    // ignore
  }
  return ''
}

function fnv1a32 (bytes) {
  let hash = 0x811c9dc5 >>> 0
  for (let i = 0; i < bytes.length; i++) {
    hash ^= bytes[i]
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash >>> 0
}

function rollNumberFromUid (uidBytes) {
  const hash = fnv1a32(uidBytes)
  return (hash % 1000000).toString().padStart(6, '0')
}

function toHex (bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join(' ')
}

async function main () {
  const dumpPath = process.argv[2]
  if (!dumpPath) {
    console.error('Usage: node examples/roll-from-dump.js <dump-file.txt>')
    process.exit(1)
  }

  // Prefer roll number from block 01 ASCII if present (as per your dump format)
  const asciiRoll = await extractAsciiFromBlock(dumpPath, 1)
  if (asciiRoll) {
    // Also show digits-only variant in case you need it
    const digits = asciiRoll.replace(/\D+/g, '')
    if (digits) console.log(`Roll (block 01 digits) : ${digits}`)
    console.log(`Roll (block 01 ASCII)  : ${asciiRoll}`)
    process.exit(0)
  }

  const uids = await extractUidsFromDump(dumpPath)
  if (!uids.length) {
    console.error('No UID found in dump. Ensure the file contains a UID line or block 0 bytes.')
    process.exit(2)
  }

  for (const uid of uids) {
    const roll = rollNumberFromUid(uid)
    console.log(`UID: ${toHex(uid)} -> roll: ${roll}`)
  }
}

main().catch(err => { console.error(err); process.exit(1) })
