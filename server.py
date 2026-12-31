# Muse Voice website server — ElevenLabs-style text-to-speech site.
#
# Serves the UI at / and does the Microsoft Edge read-aloud websocket
# itself (proper Edge headers; a browser page cannot set them).
# Python standard library only — no pip dependencies.
#
# Deploy: Hugging Face Spaces (Docker SDK, port 7860) or Render
# (PORT env var). See README.md.
# Optional password gate: set env ACCESS_PASSWORD; the UI asks once
# and sends it as X-Access-Password header on /tts. Unset = public.

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import ssl
import sys
import time
import traceback
import uuid
import zlib
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UI_FILE = os.path.join(BASE_DIR, "ui.html")
ACCESS_PASSWORD = os.environ.get("ACCESS_PASSWORD") or ""

HOST = "speech.platform.bing.com"
WS_PATH = "/consumer/speech/synthesize/readaloud/edge/v1"
TRUSTED_TOKEN = "6A5AA1D4EAFF4E9FB37E23D68491D6F4"
GEC_VERSION = "2-143.0.3650.75"

# Test hooks (VM smoke test only; unset in production).
TEST_UPSTREAM = os.environ.get("MUSEVOICE_TEST_UPSTREAM")  # "host:port" plain TCP


def log(msg):
    print("%s %s" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg),
          flush=True)


# ---------------------------------------------------------------- token
# Sec-MS-GEC v2 — port of SecMsGec.java / edge-tts drm.py
# generate_sec_ms_gec_v2 (custom CS64 + modified SHA-256).
# Verified byte-identical to the Java/JS implementations for fixed
# timestamps (see NOTES.md).

MASK = 0xFFFFFFFF
WIN_EPOCH = 11644473600
INITIAL = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
           0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
STATE = [0xFD9FBEA2, 0x91243CE7, 0xBE499094, 0xCD2E1E0A,
         0x6C006F49, 0x04BD35AB, 0xFEB0A7E4, 0x03EFFBD2]
SCHEDULE = [0xEB24BF9E, 0x1558691F, 0xA0C09EE2, 0x0CFA32BA,
            0xA622EE8C, 0xD1DD9491, 0xC0DD25A0, 0xF9E70AB6,
            0xF0C31573, 0x7058CE4E, 0x7188E606, 0x00E5AB33,
            0xD258B060, 0x72766564]
ROUND_K = [0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
           0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
           0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
           0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
           0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
           0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
           0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
           0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
           0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
           0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
           0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
           0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
           0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
           0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
           0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
           0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2]
SHA_ADJUSTMENT = 0xC9DC06A7
SIGMA0_ADJ = 0x059C0B80
SIGMA1_ADJ = 0x000B92C0
CS64_COEFF = [(0xE82E91B1, 0xB32700D0), (0x44DE24C6, 0x88DFF51D),
              (0x3BEB65BC, 0x29514038), (0xC89C5933, 0xB328CBDF),
              (0x8D1EC211, 0xD405B4D5), (0x314EF5D5, 0x26E55F3C),
              (0xE92491B1, 0x607801C6), (0xF0A5B9D5, 0x82B2C1FB),
              (0x06064CF3, 0xFA51A3DA), (0xDA79FA60, 0x207CC464),
              (0xBED20560, 0x3C3C74F3), (0x89F9C9F8, 0xD2D14B61),
              (0x35FA38C6, 0xBB04A2C1), (0xCB49E3C6, 0xC5626167)]
CS64_FACTOR = 0x82893933
CS64_ADJ0 = 0xF2F90B1A
CS64_ADJ1 = 0x0B1A0000


def _rotr(v, n):
    v &= MASK
    return ((v >> n) | (v << (32 - n))) & MASK


def _rol16(v):
    v &= MASK
    return ((v << 16) | (v >> 16)) & MASK


def _sigma0(v):
    return (_rotr(v, 7) ^ _rotr(v, 18) ^ ((v & MASK) >> 3)) & MASK


def _sigma1(v):
    return (_rotr(v, 17) ^ _rotr(v, 19) ^ ((v & MASK) >> 10)) & MASK


def _rounds(state, words, first_round):
    a, b, c, d, e, f, g, h = state
    for i in range(first_round, 64):
        k = ROUND_K[i]
        if first_round == 14 and i == 14:
            k = SHA_ADJUSTMENT
        t1 = (h + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25))
              + (g ^ (e & (f ^ g))) + k + words[i]) & MASK
        t2 = ((_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22))
              + ((a & b) | (c & (a | b)))) & MASK
        h, g, f = g, f, e
        e = (d + t1) & MASK
        d, c, b = c, b, a
        a = (t1 + t2) & MASK
    return [a, b, c, d, e, f, g, h]


def _expand(words, first_word):
    for i in range(first_word, 64):
        words[i] = (_sigma1(words[i - 2]) + words[i - 7]
                    + _sigma0(words[i - 15]) + words[i - 16]) & MASK


def _sha256_init(data):  # first 7 bytes
    words = [0] * 64
    words[14] = ((data[0] << 16) | (data[1] << 8) | data[2]) & MASK
    words[15] = ((data[3] << 24) | (data[4] << 16)
                 | (data[5] << 8) | data[6]) & MASK
    for i in range(16, 30):
        value = SCHEDULE[i - 16]
        if i - 2 >= 14:
            value += ((_sigma1(words[i - 2]) ^ SIGMA1_ADJ) if i == 16
                      else _sigma1(words[i - 2]))
        if i - 7 >= 14:
            value += words[i - 7]
        if i - 15 >= 14:
            value += ((_sigma0(words[i - 15]) ^ SIGMA0_ADJ) if i == 29
                      else _sigma0(words[i - 15]))
        words[i] = value & MASK
    words[30] = (_sigma1(words[28]) + words[23] + _sigma0(words[15])
                 + words[14] + SHA_ADJUSTMENT - ROUND_K[14]) & MASK
    _expand(words, 31)
    working = _rounds(STATE, words, 14)
    return [(INITIAL[i] + working[i]) & MASK for i in range(8)]


def _sha256_digest(data):
    length = 57 + len(data)
    rest = len(data) - 7
    zeros = (55 - length) % 64
    padded = bytearray(data[7:])
    padded.append(0x80)
    padded.extend(b"\x00" * zeros)
    padded.extend((length * 8).to_bytes(8, "big"))
    state = _sha256_init(data[:7])
    for off in range(0, len(padded), 64):
        words = [0] * 64
        for i in range(16):
            p = off + i * 4
            words[i] = int.from_bytes(padded[p:p + 4], "big")
        _expand(words, 16)
        working = _rounds(state, words, 0)
        state = [(state[i] + working[i]) & MASK for i in range(8)]
    out = bytearray()
    for w in state:
        out.extend(w.to_bytes(4, "big"))
    return bytes(out)


def _cs64_digest(data, digest):
    key_a = int.from_bytes(digest[0:4], "little") | 1
    key_b = int.from_bytes(digest[4:8], "little") | 1
    factors = [(key_a * CS64_FACTOR) & MASK, (key_b * CS64_FACTOR) & MASK]
    terms = []
    offsets = []
    for i, (coeff, off) in enumerate(CS64_COEFF):
        terms.append((coeff * factors[i % 2]) & MASK)
        offsets.append(off)
    buf = b"\x00" + data
    padded_len = len(buf) + ((-len(buf)) % 4)
    word_count = padded_len // 4
    if word_count % 2 == 1:
        word_count += 1
    for i in range(word_count):
        word = 0
        for j in range(4):
            p = i * 4 + j
            if p < len(buf):
                word |= buf[p] << (8 * j)
        term = word * (key_a if i % 2 == 0 else key_b)
        offset = _rol16(word) * (0xEF0569FB if i % 2 == 0 else 0xC31713DB)
        if i == 0:
            term += CS64_ADJ0 * factors[0]
            offset += CS64_ADJ1
        terms.append(term & MASK)
        offsets.append(offset & MASK)
    swap_acc = swap_last = state = acc = 0
    for i in range(0, len(terms), 2):
        x, y = terms[i], terms[i + 1]
        t = _rol16((offsets[i] + x) & MASK)
        q = (t * 0x76F50F34) & MASK
        swap_acc = (swap_acc + ((_rol16(q) * 0xC3EFEA97 + q) & MASK)) & MASK
        t = _rol16((offsets[i + 1] + y) & MASK)
        q = (t * 0x1881CE3C) & MASK
        swap_last = (_rol16(q) * 0x35BD1EC9 + q) & MASK
        swap_acc = (swap_acc + swap_last) & MASK

        state = (state * key_a + x) & MASK
        state = (_rol16(state) * 0xCF98B111) & MASK
        state = (_rol16(state) * 0x87085B9F) & MASK
        state = (_rol16(state) * 0x12CEB96D) & MASK
        state = (_rol16(state) * 0x257E1D83) & MASK
        acc = (acc + state) & MASK
        t = (state * key_b + y) & MASK
        t = (_rol16(t) * 0xA27416F5) & MASK
        t = (_rol16(t) * 0xD38396FF) & MASK
        state = (_rol16((_rol16(t) * 0x7C932B89) & MASK) * 0xBFA49F69) & MASK
        acc = (acc + state) & MASK
    return [(swap_last ^ state) & MASK, (swap_acc ^ acc) & MASK]


def generate_sec_ms_gec(unix_seconds):
    ticks = unix_seconds + WIN_EPOCH
    ticks -= ticks % 300
    ticks *= 1e7
    s = "%.0f" % ticks + TRUSTED_TOKEN
    data = s.encode("ascii")
    digest = _sha256_digest(data)
    cs64 = _cs64_digest(data, digest)
    head = "".join("%02X" % ((w >> (8 * i)) & 0xFF)
                   for w in cs64 for i in range(4))
    return head + "-" + digest.hex().upper()


# ------------------------------------------------------------- TTS engine

class TtsError(Exception):
    pass


class HandshakeError(TtsError):
    def __init__(self, msg, server_epoch=None):
        super().__init__(msg)
        self.server_epoch = server_epoch


_clock_skew = 0.0


def long_voice_name(voice):
    """bn-BD-NabanitaNeural -> Microsoft Server Speech Text to Speech
    Voice (bn-BD, NabanitaNeural). Edge always sends the long form;
    the short form is rejected (edge-tts config.py)."""
    m = re.fullmatch(r"([a-z]{2,}(?:-[A-Z][a-z]{3})?)-([A-Z]{2,})-(.+Neural)",
                     voice)
    if not m:
        return voice
    lang, region, name = m.group(1), m.group(2), m.group(3)
    if "-" in name:
        region = region + "-" + name[:name.find("-")]
        name = name[name.find("-") + 1:]
    return ("Microsoft Server Speech Text to Speech Voice (%s-%s, %s)"
            % (lang, region, name))


def _signed(v):
    return ("+" if v >= 0 else "") + str(int(v))


def _escape_xml(s):
    out = []
    for ch in s:
        if ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch == '"':
            out.append("&quot;")
        elif ch == "'":
            out.append("&apos;")
        elif ord(ch) >= 0x20 or ch in "\n\t":
            out.append(ch)
    return "".join(out)


def split_sentences(text):
    out, cur = [], []
    for ch in text:
        cur.append(ch)
        if ch in "।.!?\n":
            s = "".join(cur).strip()
            if s:
                out.append(s)
            cur = []
    s = "".join(cur).strip()
    if s:
        out.append(s)
    return out


def chunk_text(text, max_chars=1100):
    chunks, cur = [], ""
    for s in split_sentences(text):
        if len(s) > max_chars:
            if cur:
                chunks.append(cur)
                cur = ""
            for i in range(0, len(s), max_chars):
                chunks.append(s[i:i + max_chars])
            continue
        if cur and len(cur) + len(s) + 1 > max_chars:
            chunks.append(cur)
            cur = ""
        cur = (cur + " " + s) if cur else s
    if cur:
        chunks.append(cur)
    return chunks or [text]


def _date_string():
    return datetime.now(timezone.utc).strftime(
        "%a %b %d %Y %H:%M:%S GMT+0000 (Coordinated Universal Time)")


def _send_frame(sock, opcode, payload):
    header = bytearray()
    header.append(0x80 | opcode)
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n <= 0xFFFF:
        header.append(0x80 | 126)
        header.extend(n.to_bytes(2, "big"))
    else:
        header.append(0x80 | 127)
        header.extend(n.to_bytes(8, "big"))
    mask = secrets.token_bytes(4)
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise TtsError("connection closed by server")
        buf.extend(part)
    return bytes(buf)


class FrameReader:
    """RFC6455 message reader: fragmentation, ping/pong, and
    permessage-deflate (RSV1) inflate with context takeover.
    Returns (opcode, payload); close frame returns (8, payload) so the
    caller can report the server's close code."""

    def __init__(self, sock):
        self.sock = sock
        self.inflater = None

    def read(self):
        sock = self.sock
        assembled = bytearray()
        msg_opcode = -1
        compressed = False
        while True:
            b0, b1 = _recv_exact(sock, 2)
            fin = bool(b0 & 0x80)
            rsv1 = bool(b0 & 0x40)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            if length == 126:
                length = int.from_bytes(_recv_exact(sock, 2), "big")
            elif length == 127:
                length = int.from_bytes(_recv_exact(sock, 8), "big")
            mask = _recv_exact(sock, 4) if masked else None
            if length > 16 * 1024 * 1024:
                raise TtsError("frame too large")
            payload = bytearray(_recv_exact(sock, length)) if length else bytearray()
            if masked:
                for i in range(len(payload)):
                    payload[i] ^= mask[i % 4]
            if opcode == 9:  # ping -> pong
                _send_frame(sock, 10, bytes(payload))
                continue
            if opcode == 10:
                continue
            if opcode == 8:  # close: surface code/reason to caller
                return 8, bytes(payload)
            if opcode != 0:
                msg_opcode = opcode
                compressed = rsv1
            assembled.extend(payload)
            if fin:
                data = bytes(assembled)
                if compressed:
                    if self.inflater is None:
                        self.inflater = zlib.decompressobj(-zlib.MAX_WBITS)
                    data = self.inflater.decompress(
                        data + b"\x00\x00\xff\xff")
                return msg_opcode, data


def _read_http_headers(sock):
    buf = bytearray()
    while not buf.endswith(b"\r\n\r\n"):
        part = sock.recv(1)
        if not part:
            break
        buf.extend(part)
        if len(buf) > 65536:
            raise TtsError("headers too large")
    return buf.decode("ascii", "replace")


def _parse_date_header(headers):
    for line in headers.split("\r\n"):
        if line.lower().startswith("date:"):
            try:
                dt = datetime.strptime(line[5:].strip(),
                                       "%a, %d %b %Y %H:%M:%S %Z")
                return dt.replace(tzinfo=timezone.utc).timestamp()
            except ValueError:
                return None
    return None


def _attempt(text, voice, rate, pitch, volume):
    if TEST_UPSTREAM:
        host, _, port = TEST_UPSTREAM.partition(":")
        raw = socket.create_connection((host, int(port)), timeout=15)
        sock = raw
        host_header = TEST_UPSTREAM
    else:
        raw = socket.create_connection((HOST, 443), timeout=15)
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(raw, server_hostname=HOST)
        host_header = HOST
    try:
        sock.settimeout(45)
        conn_id = uuid.uuid4().hex
        now = time.time() + _clock_skew
        url = (WS_PATH + "?TrustedClientToken=" + TRUSTED_TOKEN
               + "&ConnectionId=" + conn_id
               + "&Sec-MS-GEC=" + generate_sec_ms_gec(now)
               + "&Sec-MS-GEC-Version=" + GEC_VERSION)
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req = ("GET " + url + " HTTP/1.1\r\n"
               "Host: " + host_header + "\r\n"
               "Upgrade: websocket\r\n"
               "Connection: Upgrade\r\n"
               "Sec-WebSocket-Key: " + ws_key + "\r\n"
               "Sec-WebSocket-Version: 13\r\n"
               "Sec-WebSocket-Extensions: permessage-deflate; "
               "client_max_window_bits\r\n"
               "Pragma: no-cache\r\n"
               "Cache-Control: no-cache\r\n"
               "Origin: chrome-extension://jdiccldimpdaibmpdkjnbmckianbfold\r\n"
               "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
               "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 "
               "Safari/537.36 Edg/143.0.0.0\r\n"
               "Accept-Encoding: gzip, deflate, br, zstd\r\n"
               "Accept-Language: en-US,en;q=0.9\r\n"
               "Cookie: muid=" + secrets.token_hex(16).upper() + ";\r\n"
               "\r\n")
        sock.sendall(req.encode("ascii"))
        headers = _read_http_headers(sock)
        if " 101" not in headers.split("\r\n")[0]:
            raise HandshakeError(
                "Voice service refused the connection ("
                + headers.split("\r\n")[0] + ").",
                _parse_date_header(headers))

        config = ("X-Timestamp:" + _date_string() + "\r\n"
                  "Content-Type:application/json; charset=utf-8\r\n"
                  "Path:speech.config\r\n\r\n"
                  '{"context":{"synthesis":{"audio":{"metadataoptions":{'
                  '"sentenceBoundaryEnabled":"true",'
                  '"wordBoundaryEnabled":"false"},'
                  '"outputFormat":"audio-24khz-48kbitrate-mono-mp3"}}}}\r\n')
        _send_frame(sock, 1, config.encode("utf-8"))

        ssml = ("<speak version='1.0' "
                "xmlns='http://www.w3.org/2001/10/synthesis' xml:lang='en-US'>"
                "<voice name='" + long_voice_name(voice) + "'>"
                "<prosody pitch='" + _signed(pitch) + "Hz' rate='"
                + _signed(rate) + "%' volume='" + _signed(volume) + "%'>"
                + _escape_xml(text) + "</prosody></voice></speak>")
        ssml_msg = ("X-RequestId:" + uuid.uuid4().hex + "\r\n"
                    "Content-Type:application/ssml+xml\r\n"
                    "X-Timestamp:" + _date_string() + "Z\r\n"
                    "Path:ssml\r\n\r\n" + ssml)
        _send_frame(sock, 1, ssml_msg.encode("utf-8"))

        audio = bytearray()
        received_paths = []
        reader = FrameReader(sock)
        while True:
            opcode, payload = reader.read()
            if opcode == 8:
                code = int.from_bytes(payload[:2], "big") if len(payload) >= 2 else -1
                reason = payload[2:].decode("utf-8", "replace")
                if audio:
                    break
                raise TtsError(
                    "Server closed the connection (code %d %s). Paths "
                    "received: %s" % (code, reason,
                                      ",".join(received_paths) or "none"))
            if opcode == 1:
                for line in payload.split(b"\r\n"):
                    if line.startswith(b"Path:"):
                        received_paths.append(
                            line[5:].decode("ascii", "replace"))
                if b"Path:turn.end" in payload:
                    break
            elif opcode == 2:
                if len(payload) < 2:
                    continue
                header_len = (payload[0] << 8) | payload[1]
                if 2 + header_len > len(payload):
                    continue
                if b"Path:audio" in payload[2:2 + header_len]:
                    audio.extend(payload[2 + header_len:])
        try:
            _send_frame(sock, 8, b"")
        except OSError:
            pass
        return bytes(audio)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def synthesize_chunk(text, voice, rate, pitch, volume):
    global _clock_skew
    try:
        return _attempt(text, voice, rate, pitch, volume)
    except HandshakeError as he:
        # 403 usually means clock skew: adopt server Date, retry once.
        if he.server_epoch:
            _clock_skew = he.server_epoch - time.time()
            log("clock skew adopted: %.1fs" % _clock_skew)
            return _attempt(text, voice, rate, pitch, volume)
        raise


def synthesize(text, voice, rate, pitch, volume):
    chunks = chunk_text(text, 1100)
    parts = []
    for i, chunk in enumerate(chunks):
        audio = synthesize_chunk(chunk, voice, rate, pitch, volume)
        if not audio:
            raise TtsError("No audio received from the voice service.")
        parts.append(audio)
        log("chunk %d/%d ok (%d bytes)" % (i + 1, len(chunks), len(audio)))
    return b"".join(parts)


# -------------------------------------------------------------- HTTP API

class Handler(BaseHTTPRequestHandler):
    server_version = "MuseVoiceWeb/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, content_type):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _password_ok(self):
        if not ACCESS_PASSWORD:
            return True
        given = self.headers.get("X-Access-Password") or ""
        return hmac.compare_digest(given, ACCESS_PASSWORD)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            try:
                with open(UI_FILE, "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except OSError as e:
                self._send(500, ("ui.html missing: %s" % e).encode(),
                           "text/plain; charset=utf-8")
        elif self.path == "/health":
            self._json(200, {"app": "muse-voice", "ok": True,
                             "password_required": bool(ACCESS_PASSWORD)})
        elif self.path == "/ping":
            self._json(200, {"app": "muse-voice", "ok": True})
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        if self.path != "/tts":
            self._send(404, b"not found", "text/plain")
            return
        if not self._password_ok():
            self._json(401, {"error": "password-required"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 200000:
                raise TtsError("text too large")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            text = str(payload.get("text") or "").strip()
            voice = str(payload.get("voice") or "")
            rate = max(-50, min(50, int(payload.get("rate") or 0)))
            pitch = max(-50, min(50, int(payload.get("pitch") or 0)))
            volume = max(-50, min(50, int(payload.get("volume") or 0)))
            if not text:
                raise TtsError("empty text")
            if len(text) > 5000:
                raise TtsError("text too long (max 5000 characters)")
            if not voice.replace("-", "").replace("_", "").isalnum():
                raise TtsError("bad voice")
            log("tts request voice=%s chars=%d rate=%+d pitch=%+d vol=%+d"
                % (voice, len(text), rate, pitch, volume))
            audio = synthesize(text, voice, rate, pitch, volume)
            log("tts done %d bytes" % len(audio))
            self._send(200, audio, "audio/mpeg")
        except TtsError as e:
            log("tts error: %s" % e)
            self._json(502, {"error": str(e)})
        except (OSError, ssl.SSLError) as e:
            log("tts network error: %s" % e)
            self._json(502, {"error": "Network problem: %s" % e})
        except Exception:
            log("tts unexpected error:\n" + traceback.format_exc())
            self._json(500, {"error": "internal error"})


def main():
    port = int(os.environ.get("PORT") or 7860)
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    log("Muse Voice website serving on 0.0.0.0:%d (password gate %s)"
        % (port, "ON" if ACCESS_PASSWORD else "off"))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
