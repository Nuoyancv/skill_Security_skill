"""图片、SVG、字节码和熵。

图片的像素读不了，但图片里夹带的文字读得了：PNG 的文字块、JPEG 的注释段、GIF 的注释、WebP 的 XMP。
同样的规则再用一遍，写给模型的句子和命令藏在这里也照样报。字节码不反序列化，只把里面的文字取出来过规则。
"""
import math
import re
import zlib

from . import decode, detect, rules
from .util import quoted

IMAGE_MAGIC = {
    ".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",), ".gif": (b"GIF87a", b"GIF89a"),
    ".bmp": (b"BM",), ".ico": (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"),
}
RUN = re.compile(rb"[\x20-\x7e]{8,}")
URL = re.compile(r"https?://[^\s'\"<>)\\]+", re.I)
EVENT = re.compile(r"<\s*(?:script\b|iframe\b|object\b|embed\b|set\b|animate\b|handler\b)|\bon[a-z]+\s*=|javascript:", re.I)
MAX_TEXTS, MAX_TEXT, MAX_STRINGS, MAX_STRINGS_SIZE = 40, 4096, 400, 1 << 20


def is_image(ext, head):
    """Whether the bytes start the way a file with this extension should. Without an extension,
    whether they start like any kind of picture."""
    if not ext:
        return (any(isinstance(signs, tuple) and head.startswith(signs) for signs in IMAGE_MAGIC.values())
                or head[:4] == b"RIFF" and head[8:12] == b"WEBP" or head[4:8] == b"ftyp")
    if ext == ".webp":
        return head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    if ext == ".heic":
        return head[4:8] == b"ftyp" and head[8:12] in (b"heic", b"mif1", b"heix", b"heim", b"heis", b"hevc", b"hevx")
    return head.startswith(IMAGE_MAGIC.get(ext, (b"\0\0no-such-image",)))


def _png(data):
    out, pos = [], 8
    while pos + 12 <= len(data) and len(out) < MAX_TEXTS:
        size = int.from_bytes(data[pos:pos + 4], "big")
        tag, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + min(size, 1 << 16)]
        pos += 12 + size
        try:
            if tag == b"tEXt" and b"\0" in body:
                keyword, _, text = body.partition(b"\0")
                out.append((keyword.decode("latin-1"), text))
            elif tag == b"zTXt" and b"\0" in body:
                keyword, _, rest = body.partition(b"\0")
                out.append((keyword.decode("latin-1"), zlib.decompressobj().decompress(rest[1:], MAX_TEXT)))
            elif tag == b"iTXt" and body.count(b"\0") >= 3:
                keyword, flags, _, text = body.split(b"\0", 3)
                if flags[:1] == b"\x01":
                    text = zlib.decompressobj().decompress(text, MAX_TEXT)
                out.append((keyword.decode("latin-1"), text))
        except (zlib.error, ValueError):
            continue
    return out


def _jpeg(data):
    """Comment and application segments, up to the point where the picture starts."""
    out, pos = [], 2
    while pos + 4 <= len(data) and len(out) < MAX_TEXTS:
        if data[pos] != 0xFF:
            pos += 1
            continue
        marker = data[pos + 1]
        if marker in (0x00, 0x01, 0xD8) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        size = int.from_bytes(data[pos + 2:pos + 4], "big")
        body = data[pos + 4:pos + 4 + max(0, min(size, 1 << 16) - 2)]
        if marker == 0xFE or 0xE0 <= marker <= 0xEF:
            out.append(("COM" if marker == 0xFE else "APP%d" % (marker - 0xE0), body))
        if marker == 0xDA:
            break
        pos += 2 + max(size, 2)
    return out


def _gif(data):
    """Comment extensions: 21 FE, then blocks of at most 255 bytes, ended by an empty block."""
    out, pos = [], data.find(b"\x21\xfe", 13)
    while pos > 0 and len(out) < MAX_TEXTS:
        text, pos = [], pos + 2
        while pos < len(data) and data[pos] and len(text) < MAX_TEXT:
            text.append(data[pos + 1:pos + 1 + data[pos]])
            pos += 1 + data[pos]
        out.append(("Comment", b"".join(text)))
        pos = data.find(b"\x21\xfe", pos + 1)
    return out


def _webp(data):
    out, pos = [], 12
    while pos + 8 <= len(data) and len(out) < MAX_TEXTS:
        tag, size = data[pos:pos + 4], int.from_bytes(data[pos + 4:pos + 8], "little")
        if tag in (b"XMP ", b"EXIF"):
            out.append(("XMP" if tag == b"XMP " else "EXIF", data[pos + 8:pos + 8 + min(size, MAX_TEXT)]))
        pos += 8 + size + (size & 1)
    return out


def _readable(text):
    text = text.replace(b"\0", b"").decode("utf-8", "replace").strip()
    return text if text and sum(1 for ch in text if ch.isprintable() or ch in "\n\t") / len(text) >= 0.95 else ""


def texts(path, data, ext):
    """(keyword, text) of what an image carries besides its picture."""
    if ext == ".png" or data[:4] == b"\x89PNG":
        found = _png(data)
    elif ext in (".jpg", ".jpeg") or data[:3] == b"\xff\xd8\xff":
        found = _jpeg(data)
    elif ext == ".gif" or data[:4] in (b"GIF8",):
        found = _gif(data)
    elif ext == ".webp" or data[:4] == b"RIFF":
        found = _webp(data)
    else:
        found = []
    out = []
    for keyword, body in found:
        if keyword in ("COM", "XMP") or keyword.startswith("APP"):
            out += [(keyword, _readable(run)) for run in RUN.findall(body)[:10]]
        else:
            out.append((keyword, _readable(body)))
    return [(k, t[:MAX_TEXT]) for k, t in out if t]


def image(rec, out, vol):
    """Read what an image carries besides its picture, and run the rules for hidden text on it."""
    data = vol.read(rec["path"], 2 << 20)
    if not data:
        return
    for keyword, text in texts(rec["path"], data, rec["ext"]):
        where = "%s（%s）" % (rec["path"], keyword)
        out["mediatext"].append("%s  %s" % (where, quoted(text.replace("\n", " "), 120)))
        for url in URL.findall(text)[:5]:
            out["urls"].append((url.rstrip(".,;:)"), where))
        detect.hidden(rec["path"], "元数据 " + keyword, text, out)


def svg(rec, out):
    """An SVG is a document that can run script when it is opened."""
    m = EVENT.search(rec["text"])
    if m:
        line = rec["text"].count("\n", 0, m.start()) + 1
        out["findings"].append(rules.make("SVG-SCRIPT", "%s:%d" % (rec["path"], line),
                                          rec["text"].split("\n")[line - 1].strip()[:120]))


def bytecode(rec, out, vol):
    """A .pyc without its source: nothing of its logic can be read, so its strings are at least read."""
    data = vol.read(rec["path"], MAX_STRINGS_SIZE)
    if not data:
        return
    out["findings"].append(rules.make("CODE-BYTECODE", rec["path"], ""))
    shown = 0
    for run in RUN.findall(data)[:MAX_STRINGS]:
        text = run.decode("utf-8", "replace")
        if len(text) < 12 and "://" not in text:
            continue
        for url in URL.findall(text)[:3]:
            out["urls"].append((url.rstrip(".,;:)"), rec["path"] + "（字节码）"))
        if decode.COMMAND.search(text):
            from . import shellan
            shellan.command(text, out, "%s（字节码）" % rec["path"], "字节码")
            out["mediatext"].append("%s（字节码）  %s" % (rec["path"], quoted(text, 120)))
            shown += 1
        detect.hidden(rec["path"], "字节码", text, out)
        if shown >= 10:
            break


def entropy(rec, out):
    """A long stretch of characters without a gap, and how unpredictable the file's bytes are."""
    text = rec["text"]
    longest = max((len(t) for t in text.split()), default=0)
    if len(text) < 512 or longest < 600:
        return
    sample, counts = text[:65536].encode("utf-8", "replace"), {}
    for byte in sample:
        counts[byte] = counts.get(byte, 0) + 1
    bits = -sum(n / len(sample) * math.log2(n / len(sample)) for n in counts.values())
    if bits < 4.5:
        return
    out["entropy"].append("%s  最长一段 %d 个字符没有间隔，熵 %.2f 每字节（%d B）：像加密、压缩或编码过的内容，而不是文字" % (
        rec["path"], longest, bits, rec["size"]))
