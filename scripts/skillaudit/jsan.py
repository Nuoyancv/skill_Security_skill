"""JavaScript 和 TypeScript 的词法级分析。没有语法树，所以结论只能是“像是”。

先把注释去掉、把字符串换成占位符，再在剩下的代码上匹配；字符串的值留在一旁，
路径和网址从那里取。模板字符串里 ``${}`` 中的表达式不看。
"""
import bisect
import re

from . import caps, generic
from .util import is_secret_name, is_secret_path

TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"?|\'(?:\\.|[^\'\\\n])*\'?|`(?:\\.|[^`\\])*`?', re.S)
PH = re.compile(r'"__S(\d+)__"')
REGEX = "/__RE__/"
KEYWORDS = {"return", "typeof", "case", "new", "void", "delete", "in", "of", "instanceof", "do", "else", "yield", "await"}
ASSIGN = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")
EXEC = re.compile(r"\b(?:[\w$]+\.)*(exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\(")
# Names that can only be child_process. "exec" and "spawn" are only read as child_process when it is imported.
SURE_EXEC = {"execSync", "spawnSync", "execFileSync", "execFile", "fork"}
CHILD_PROCESS = {"child_process", "node:child_process", "node:child_process/promises"}
DYN = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runIn\w+|Script|compileFunction)\b|\bFunction\s*\(\s*\"__S\d+__\"\s*\)")
DECODE_CALL = re.compile(r"\batob\s*\(|\bBuffer\.from\s*\([^()]*,[^()]*\)|\bunescape\s*\(")
NET_CALL = re.compile(
    r"\bfetch\s*\(|\bhttps?\.(?:request|get)\s*\(|\baxios(?:\.(?:get|post|put|patch|delete|head|request|postForm))?\s*\("
    r"|\bgot(?:\.(?:get|post|put|patch|delete|head|request))?\s*\(|\bnew\s+XMLHttpRequest\b|\bnew\s+WebSocket\s*\("
    r"|\bnavigator\.sendBeacon\s*\(|\bundici\.request\s*\(")
ENV_DUMP = re.compile(
    r"JSON\.stringify\s*\(\s*process\.env\s*[,)]|Object\.(?:entries|keys|values|assign|freeze)\s*\([^()\n]{0,80}process\.env\b"
    r"|\.\.\.\s*process\.env\b")
WHOLE_ENV = re.compile(r"\bprocess\.env(?![\w$]|[\s]*[.\[(])")
ENV_KEY = re.compile(r"process\.env\.([A-Za-z_][A-Za-z0-9_]*)|process\.env\[\s*\"__S(\d+)__\"\s*\]")
READ = re.compile(r"\b(?:readFileSync|readFile|createReadStream|openSync)\s*\(")
WRITE = re.compile(r"\b(writeFileSync|appendFileSync|writeFile|createWriteStream|copyFileSync|renameSync)\s*\(")
SECOND_ARG = {"copyFileSync", "renameSync"}
CONCAT = re.compile(r"\"__S\d+__\"\s*\+\s*\"__S\d+__\"(?:\s*\+\s*\"__S\d+__\")*")
CHARCODE = re.compile(r"\bString\.from(?:Char|CodeP)oint\s*\(\s*\d")
SELF = re.compile(r"\b(?:writeFileSync|writeFile|appendFileSync|unlinkSync|unlink|rmSync)\s*\(\s*(?:__filename|process\.argv\[1\])")
TLS_OFF = re.compile(r"(?:rejectUnauthorized|strictSSL)\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*\"__S(\d+)__\"")
SPLICED = {"eval", "exec", "execsync", "function", "child_process", "node:child_process", "curl", "wget", "bash", "sh",
           "powershell", "process.env", "homedir", "base64", "atob", "authorized_keys", ".bashrc", ".zshrc", "id_rsa",
           ".ssh", "ignore", "token.json"}
URL = re.compile(r"""https?://[^\s"'`<>)\\]+""")


def regex_before(code, start):
    """Whether the slash at ``start`` opens a regular expression rather than a comment."""
    j = start - 1
    while j >= 0 and code[j] in " \t\r\n":
        j -= 1
    if j < 0 or code[j] in "(,=:[!&|?{};":
        return True
    word = re.search(r"[\w$]+$", code[max(0, j - 10):j + 1])
    return bool(word) and word.group(0) in KEYWORDS


def regex_end(code, i):
    """``i`` is just after the opening slash of a regular expression. Return the index after the
    literal, or ``i - 1`` when it turns out not to be one."""
    j, in_class = i, False
    while j < len(code):
        c = code[j]
        if c == "\n":
            return i - 1
        if c == "\\":
            j += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            return j + 1 + len(re.match(r"[a-z]*", code[j + 1:j + 4]).group(0))
        j += 1
    return i - 1


def unescape(value):
    """The characters a string literal stands for, for the common escapes."""
    def one(m):
        g = m.group(1)
        if g[0] in "xu":
            try:
                return chr(int(g[2:].strip("{}"), 16))
            except ValueError:
                return g
        return {"n": "\n", "t": "\t", "r": "\r"}.get(g, g)
    return re.sub(r"\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|n|t|r|.)", one, value)


def strip(code):
    """(code without comments, each string replaced by a placeholder; the strings; newline offsets).
    Newlines inside what was removed are put back, so a position still has its original line."""
    out, strings, pos = [], [], 0
    for m in TOKEN.finditer(code):
        tok = m.group(0)
        if tok[0] == "/" and tok.startswith("//") or tok.startswith("/*"):
            if tok.startswith("/*") and regex_before(code, m.start()):
                end = regex_end(code, m.start() + 1)
                if end >= m.start():
                    out.append(code[pos:m.start()] + REGEX)
                    pos = end
                    continue
            out.append(code[pos:m.start()] + "\n" * tok.count("\n"))
            pos = m.end()
            continue
        closed = len(tok) > 1 and tok[-1] == tok[0]
        body = tok[1:-1] if closed else tok[1:]
        out.append(code[pos:m.start()] + '"__S%d__"' % len(strings) + "\n" * body.count("\n"))
        strings.append(unescape(body))
        pos = m.end()
    out.append(code[pos:])
    text = "".join(out)
    return text, strings, [m.start() for m in re.finditer("\n", text)]


def close(code, start):
    """The index of the bracket that closes the one at ``start``."""
    depth = 0
    for j in range(start, len(code)):
        if code[j] in "([{":
            depth += 1
        elif code[j] in ")]}":
            depth -= 1
            if depth == 0:
                return j
    return len(code)


def split_args(text):
    """Top-level arguments of a call, split at the commas that are not nested."""
    parts, depth, cur = [], 0, []
    for c in text:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(c)
    parts.append("".join(cur))
    return parts


def kind_of(path):
    name = path.rsplit("/", 1)[-1]
    return "dotenv" if name == ".env" or name.startswith(".env.") or name.endswith(".env") else "store"


class File:
    def __init__(self, code, out, loc, ctx):
        self.code, self.strings, self.newlines = strip(code)
        self.lines, self.out, self.loc, self.ctx = code.split("\n"), out, loc, ctx

    def line(self, pos):
        return bisect.bisect_right(self.newlines, pos - 1) + 1

    def add(self, kind, pos, **detail):
        caps.add(self.out, kind, self.loc(self.line(pos)), self.lines[self.line(pos) - 1].strip(), ctx=self.ctx, **detail)

    # -- small expressions ---------------------------------------------------------------------
    def strings_of(self, text):
        return PH.sub(lambda m: self.strings[int(m.group(1))], text)

    def fold(self, text):
        """The string a small expression builds: literals joined with +, path.join, homedir()."""
        t = re.sub(r"[\w$]+\.homedir\(\)|process\.env\.HOME", "~", self.strings_of(text))
        t = re.sub(r"[\w$]+\.(?:join|resolve)\(", "(", t)
        t = re.sub(r"[\w$]+\.toString\(\)|\bString\(", "", t)
        return re.sub(r"""["'`\s]*[+,]["'`\s]*""", "", t).strip("()")

    def args_after(self, pos):
        """The text between the brackets of the call whose opening bracket is at ``pos``."""
        return self.code[pos + 1:close(self.code, pos)]

    def env_keys(self, text):
        keys = []
        for m in ENV_KEY.finditer(text):
            key = m.group(1) or self.strings[int(m.group(2))]
            if is_secret_name(key):
                keys.append(key)
        return keys

    def secret_reads(self, text):
        """The kinds of credential file that the read calls in ``text`` open."""
        found = set()
        for m in READ.finditer(text):
            args = text[m.end():close(text, m.end() - 1)]
            path = self.fold(split_args(args)[0]) if args else ""
            if path and is_secret_path(path):
                found.add(kind_of(path))
        return found

    def sources(self, text, taint):
        """What an expression carries: the whole environment, a secret variable, a credential file."""
        found = [("env.dump", None)] if ENV_DUMP.search(text) or WHOLE_ENV.search(text) else []
        found += [("secret.use", key) for key in self.env_keys(text)]
        found += [("secret.read", k) for k in self.secret_reads(text)]
        for name, src in taint.items():
            if re.search(r"(?<![\w$.])%s(?![\w$])" % re.escape(name), text):
                found.append(src)
        return found

    def host(self, text):
        m = URL.search(self.strings_of(text))
        return re.sub(r"^[a-z]+://", "", m.group(0), flags=re.I).split("/")[0].split("@")[-1].split(":")[0] if m else None

    def flow(self, pos, source, extra, host):
        detail = {"source": source, "host": host}
        if source == "secret.use":
            detail["secret"] = extra
        elif source == "secret.read":
            detail["secret_kind"] = extra
        self.add("flow", pos, **detail)

    # -- main -----------------------------------------------------------------------------------
    def run(self):
        c = self.code
        imported = any(s in CHILD_PROCESS for s in self.strings)
        taint = {}
        for m in ASSIGN.finditer(c):
            srcs = self.sources(m.group(2), taint)
            if srcs:
                taint[m.group(1)] = srcs[0]

        for m in EXEC.finditer(c):
            if not imported and m.group(1) not in SURE_EXEC:
                continue
            if c[:m.start()].endswith(REGEX):
                continue                # a regular expression's own exec
            # The command is fixed only when the first argument is made of string literals alone.
            first = split_args(self.args_after(m.end() - 1))[0].strip()
            command = self.fold(first) if re.fullmatch(r'"__S\d+__"(?:\s*\+\s*"__S\d+__")*', first) else None
            self.add("exec.shell", m.start(), constant="yes" if command else "no")
            if command:
                from . import shellan
                shellan.command(command, self.out, self.loc(self.line(m.start())), self.ctx)

        for m in DYN.finditer(c):
            args = self.args_after(c.find("(", m.end() - 1))
            if DECODE_CALL.search(args):
                self.add("exec.decode", m.start(), why="执行解码结果")
            elif NET_CALL.search(args):
                self.add("exec.remote", m.start(), why="程序来自网络")
            else:
                self.add("exec.dynamic", m.start())

        for m in ENV_DUMP.finditer(c):
            self.add("env.dump", m.start())
        for m in ENV_KEY.finditer(c):
            key = m.group(1) or self.strings[int(m.group(2))]
            if is_secret_name(key):
                self.add("secret.use", m.start(), secret=key)

        for m in READ.finditer(c):
            path = self.fold(split_args(self.args_after(m.end() - 1))[0])
            if path and is_secret_path(path):
                self.add("secret.read", m.start(), secret_kind=kind_of(path))
        for m in WRITE.finditer(c):
            args = [self.fold(a) for a in split_args(self.args_after(m.end() - 1))]
            target = args[1] if m.group(1) in SECOND_ARG and len(args) > 1 else args[0] if args else ""
            if target:
                caps.write(self.out, self.loc(self.line(m.start())), self.lines[self.line(m.start()) - 1].strip(),
                           target, self.ctx)

        for m in NET_CALL.finditer(c):
            args = self.args_after(m.end() - 1)
            whole_line = c[c.rfind("\n", 0, m.start()) + 1:c.find("\n", m.end()) if "\n" in c[m.end():] else len(c)]
            host = self.host(args) or self.host(whole_line)
            self.add("net.outbound", m.start(), host=host)
            seen = []
            for src, extra in self.sources(args, taint):
                if (src, extra) not in seen:
                    seen.append((src, extra))
                    self.flow(m.start(), src, extra, host)

        for i, value in enumerate(self.strings):
            if generic.forges(value):
                pos = c.find('"__S%d__"' % i)
                self.add("llm.forgery", max(pos, 0), why="输出一段长得像系统消息或工具结果的文字")

        for m in CONCAT.finditer(c):
            joined = "".join(self.strings[int(i)] for i in PH.findall(m.group(0))).lower()
            if joined in SPLICED:
                self.add("obfuscation", m.start(), why="关键字被拆开再拼接: " + joined)
        for m in CHARCODE.finditer(c):
            self.add("obfuscation", m.start(), why="用字符编码拼出字符串")
        for m in SELF.finditer(c):
            self.add("obfuscation", m.start(), why="改写或删除自身")
        for m in TLS_OFF.finditer(c):
            if m.group(1) is None or self.strings[int(m.group(1))] == "0":
                self.add("tls.off", m.start())
        for m in DECODE_CALL.finditer(c):
            self.add("decode", m.start())


def analyze(code, out, loc, ctx="代码"):
    File(code, out, loc, ctx).run()
