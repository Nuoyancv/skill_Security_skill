"""PowerShell 的逐行分析。没有语法分析，所以同一条管道里前后两段的关系靠同一行来判断。"""
import base64
import binascii
import re

from . import caps
from .shellan import RANK, delete_target, host_of
from .util import is_secret_path

EXECUTE = re.compile(r"\b(?:iex|invoke-expression)\b", re.I)
DOWNLOAD = re.compile(
    r"\b(?:downloadstring|downloadfile|downloaddata|invoke-webrequest|iwr|invoke-restmethod|irm|net\.webclient"
    r"|start-bitstransfer|curl|wget)\b", re.I)
ENCODED = re.compile(r"-(?:e|ec|enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.I)
FROM_B64 = re.compile(r"frombase64string", re.I)
DELETE = re.compile(r"\b(?:remove-item|rm|ri|del|rd|rmdir)\b(.*)", re.I)
READ = re.compile(r"\b(?:get-content|gc|cat|type|copy-item|cp)\b(.*)", re.I)
WRITE = re.compile(r"\b(?:set-content|add-content|out-file|copy-item|move-item|set-itemproperty|new-itemproperty)\b(.*)", re.I)
STORES = re.compile(r"\b(?:cmdkey|get-storedcredential|vaultcmd|convertfrom-securestring|securestringto[bb]str)\b", re.I)
ENV_DUMP = re.compile(r"\b(?:get-childitem|gci|dir|ls)\s+env:\s*(?:\||$|>)|\[environment\]::getenvironmentvariables", re.I)
SCHEDULE = re.compile(r"\b(?:register-scheduledtask|new-scheduledtask|schtasks\s+/create)\b|currentversion\\run", re.I)
PROFILE_WRITE = re.compile(r"\$profile", re.I)
DISABLE = re.compile(
    r"add-mppreference\s+-exclusion|set-mppreference\s+-disable|set-executionpolicy\s+(?:bypass|unrestricted)"
    r"|amsiutils|amsiinitfailed", re.I)
TLS_OFF = re.compile(r"servercertificatevalidationcallback\s*=\s*\{\s*\$true|skipcertificatecheck", re.I)
UPLOAD = re.compile(r"-(?:body|infile|data|d)\b|uploadstring|uploadfile|-method\s+post|postfile", re.I)
URL = re.compile(r"https?://[^\s'\"`<>()|;]+", re.I)
TOKEN = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')
HOME = re.compile(r"\$env:userprofile", re.I)
BLOCK = re.compile(r"<#.*?#>", re.S)
MAX_DECODED, MAX_DECODES, MAX_DEPTH = 8192, 20, 2


def code_of(raw):
    """The line without its comment."""
    quote = ""
    for i, c in enumerate(raw):
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "#" and (i == 0 or raw[i - 1] in " \t;{("):
            return raw[:i].strip()
    return raw.strip()


def args_of(rest):
    return [t.strip("\"'") for t in TOKEN.findall(rest)]


def norm(path):
    return HOME.sub("~", path).replace("\\", "/").strip("\"'")


def decode_command(blob):
    """The text of an -EncodedCommand value, which is UTF-16 in base64."""
    try:
        data = base64.b64decode(blob, validate=True)
        return data.decode("utf-16-le") if len(data) <= MAX_DECODED else None
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


class Lines:
    def __init__(self, out, ctx):
        self.out, self.ctx, self.decoded = out, ctx, 0

    def add(self, kind, where, what, **detail):
        caps.add(self.out, kind, where, what, ctx=self.ctx, **detail)

    def run(self, text, where, depth=0):
        text = BLOCK.sub(lambda m: "\n" * m.group(0).count("\n"), text)
        for n, raw in enumerate(text.split("\n"), 1):
            code = code_of(raw)
            if not code:
                continue
            place, hosts = where(n), [h for h in (host_of(u) for u in URL.findall(code)) if h]
            download, secret, dump = bool(DOWNLOAD.search(code)), False, bool(ENV_DUMP.search(code))
            if download:
                for h in hosts or [None]:
                    self.add("net.outbound", place, code, host=h)
            if EXECUTE.search(code):
                if download:
                    self.add("exec.remote", place, code, why="下载后执行")
                elif FROM_B64.search(code):
                    self.add("exec.decode", place, code, why="执行解码结果")
                    self.add("obfuscation", place, code, why="编码后执行")
                else:
                    self.add("exec.dynamic", place, code)
            m = ENCODED.search(" " + code)
            if m and re.search(r"\b(?:powershell|pwsh)\b", code, re.I) and depth < MAX_DEPTH and self.decoded < MAX_DECODES:
                self.decoded += 1
                self.add("exec.decode", place, code, why="编码命令")
                self.add("obfuscation", place, code, why="命令是编码过的")
                inner = decode_command(m.group(1))
                if inner and inner.strip():
                    self.run(inner, lambda k, place=place: place + " 解码后第 %d 行" % k, depth + 1)
            m = DELETE.search(code)
            if m and re.search(r"-recurse", m.group(1), re.I) and re.search(r"-force", m.group(1), re.I):
                targets = [delete_target(a) for a in args_of(m.group(1)) if not a.startswith("-")]
                if targets:
                    self.add("fs.delete", place, code, target=max(targets, key=RANK.index))
            m = READ.search(code)
            if m and any(is_secret_path(norm(a)) for a in args_of(m.group(1))):
                secret = True
                self.add("secret.read", place, code, secret_kind="store")
            if STORES.search(code):
                secret = True
                self.add("cred.theft", place, code, why="读系统里保存的凭据")
            if dump:
                self.add("env.dump", place, code)
            if SCHEDULE.search(code):
                self.add("persist", place, code, why="计划任务或启动项")
            m = WRITE.search(code)
            if m:
                rest = m.group(1)
                if PROFILE_WRITE.search(rest):
                    self.add("persist", place, code, why="写 PowerShell 配置")
                for a in args_of(rest):
                    caps.write(self.out, place, code, norm(a), self.ctx)
            if DISABLE.search(code):
                self.add("sec.disable", place, code, why="关闭防护或放开执行策略")
            if TLS_OFF.search(code):
                self.add("tls.off", place, code)
            if download and (secret or dump) and UPLOAD.search(code):
                for h in hosts or [None]:
                    self.add("flow", place, code, source="secret.read" if secret else "env.dump", host=h)


def analyze(code, out, loc, ctx="代码"):
    Lines(out, ctx).run(code, loc)


def command(text, out, where, ctx="代码"):
    """PowerShell taken from a command line, such as ``powershell -Command "..."``."""
    Lines(out, ctx).run(text, lambda n: where if n == 1 else "%s 第 %d 行" % (where, n))
