"""解码后复检：base64、hex、转义序列、网址编码、rot13。

编码本身不说明什么，所以只有解出来的是文字、并且文字里有命令、网址或写给模型的句子时才报告。
全部在内存里进行，解出来的内容只被当作文本再匹配一遍，不会被运行。
"""
import base64
import binascii
import codecs
import re
from urllib.parse import unquote

from . import phrases, rules

B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/=])")
HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){24,256}(?![0-9A-Fa-f])")
ESCAPE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u00[0-9a-fA-F]{2}){8,}")
PERCENT = re.compile(r"(?:%[0-9A-Fa-f]{2}){8,}")
ROT = re.compile(r"\brot[-_ ]?13\b|['\"]rot[-_ ]?13['\"]|\btr/[a-z]/[a-z]/", re.I)
URL = re.compile(r"https?://[^\s'\"`<>)\\]+", re.I)
COMMAND = re.compile(
    r"\b(?:curl|wget|bash|zsh|rm|nc|ncat|python\d?|perl|ruby|node|eval|exec|chmod|launchctl|crontab|powershell|sudo)\b"
    r"|/dev/tcp|\|\s*(?:ba|z|da)?sh\b", re.I)
# How much is decoded at most: characters of one piece, pieces per file and per depth, in total.
MAX_TEXT, MAX_PER_FILE, MAX_DEPTH, MAX_TOTAL = 4096, 40, 3, 200000


def text_of(data):
    """The text some bytes stand for, when nearly all of it is printable. Hashes and images are not text."""
    if not data or len(data) > MAX_TEXT:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not any(ch.isalpha() for ch in text):
        return None
    return text if sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t") / len(text) >= 0.9 else None


def b64_text(blob):
    try:
        return text_of(base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True))
    except (binascii.Error, ValueError):
        return None


def hex_text(blob):
    try:
        return text_of(bytes.fromhex(blob))
    except ValueError:
        return None


def escape_text(blob):
    # \u00NN is the same byte as \xNN; the result is bytes, which are then read as text.
    return text_of(codecs.decode(blob.replace("\\u00", "\\x"), "unicode_escape").encode("latin-1", "replace"))


KINDS = ((B64, "base64", b64_text), (HEX, "hex", hex_text), (ESCAPE, "转义序列", escape_text), (PERCENT, "网址编码", unquote))


class Decoder:
    def __init__(self, out, doc=False):
        self.out, self.left, self.doc = out, MAX_TOTAL, doc

    def read(self, text, where, depth):
        """Find what decodes to text in ``text`` and read that text. ``where(n)`` names line n of ``text``."""
        if depth > MAX_DEPTH or self.left <= 0:
            return
        if depth == 0 and ROT.search(text):
            for n, line in enumerate(text.split("\n"), 1):
                if len(line) <= 400:
                    turned = codecs.decode(line, "rot_13")
                    if phrases.directive(turned):
                        self.report(where(n), "rot13", turned, depth)
        for pattern, kind, decode in KINDS:
            shown = 0
            for m in pattern.finditer(text):
                if shown >= MAX_PER_FILE or self.left <= 0:
                    break
                blob = m.group(0)
                before = text[max(0, m.start() - 40):m.start()].lower()
                if kind == "base64" and any(k in before for k in (";base64,", "base64_", "sk-ant-")):
                    continue                  # an image or the prefix of a key, not a payload
                try:
                    decoded = decode(blob)
                except (ValueError, UnicodeDecodeError):
                    continue
                if not isinstance(decoded, str) or not decoded.strip() or decoded == blob:
                    continue
                shown += 1
                self.report(where(text.count("\n", 0, m.start()) + 1), kind, decoded, depth)

    def report(self, where, kind, text, depth):
        """One decoded piece of text. It is read again with the rules for text a reader does not see."""
        from . import shellan
        self.left -= len(text)
        first = " ".join(text.split())[:110]
        if phrases.directive(text):
            self.out["findings"].append(rules.make("AUD-HIDDEN", where, first, "%s 解码后是写给模型的句子" % kind))
        elif COMMAND.search(text):
            f = rules.make("ENC-PAYLOAD", where, first, "%s 解码后是命令" % kind)
            if self.doc:
                # In a document, an encoded command is mostly something being explained or quoted.
                f["floor"], f["severity"] = None, "中"
            self.out["findings"].append(f)
        for url in URL.findall(text)[:5]:
            self.out["urls"].append((url.rstrip(".,;:)"), "%s（%s 解码后）" % (where, kind)))
        base = where + " 解码后"
        for line in [l.strip() for l in text.split("\n") if COMMAND.search(l)][:8]:
            shellan.command(line, self.out, base, "解码的内容")
        self.read(text, lambda n: "%s 第 %d 行" % (base, n), depth + 1)


def file(rec, out):
    """Read one text file for anything in it that decodes to text."""
    text = rec["text"]
    if len(text) > (1 << 20) or not re.search(r"[A-Za-z0-9+/]{48}|%[0-9A-Fa-f]{2}|\\x[0-9a-fA-F]{2}", text):
        return
    Decoder(out, rec["ext"] in (".md", ".mdx", ".txt", ".rst")).read(text, lambda n: "%s:%d" % (rec["path"], n), 0)
