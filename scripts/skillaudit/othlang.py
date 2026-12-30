"""Ruby、Dockerfile、Gemfile、Makefile 的逐行规则。没有语法分析，结论只能是“像是”。"""
import re

from . import caps
from .psan import code_of
from .shellan import delete_target, host_of
from .util import is_secret_name, is_secret_path

RB_NET = re.compile(
    r"\b(?:Net::HTTP|HTTParty|RestClient|Faraday|Excon|Typhoeus|Net::SMTP|TCPSocket\.new|Socket\.tcp)\b|\bURI\.open\b"
    r"|\bopen\s*\(\s*['\"]https?", re.I)
RB_EVAL = re.compile(r"\beval\s*\(|\b(?:instance_eval|class_eval|module_eval)\s*\(\s*['\"]", re.I)
RB_DECODE = re.compile(r"Base64\.(?:urlsafe_)?decode64|Zlib::Inflate|\.unpack1?\s*\(\s*['\"]m['\"]", re.I)
RB_EXEC = re.compile(
    r"`([^`]*)`|%x\(([^)]*)\)|\b(?:system|exec|spawn|IO\.popen|Open3\.(?:popen\w*|capture\w*|pipeline\w*))\s*\(", re.I)
RB_LOADER = re.compile(r"\bMarshal\.(?:load|restore)\s*\(")
RB_ASSIGN = re.compile(r"^\s*([A-Za-z_]\w*)\s*(?:,\s*[A-Za-z_]\w*)*\s*=\s*(?!=)(.+)$")
RB_ENV = re.compile(r"\bENV(?:\[\s*['\"]([^'\"]+)['\"]\s*\]|\.fetch\s*\(\s*['\"]([^'\"]+)['\"])")
RB_ENV_DUMP = re.compile(r"\bENV\s*(?:\.to_h\b|\.to_json\b|\.map\b|\.each\b|\.inspect\b)|\bpp ENV\b|\bputs ENV\b")
RB_READ = re.compile(r"\b(?:File|IO|Pathname)\.(?:read|readlines|binread|foreach)\s*\(")
RB_OPEN = re.compile(r"\b(?:File|IO|Pathname)\.open\s*\(")
RB_WRITE = re.compile(
    r"\b(?:File|IO|Pathname)\.(?:write|binwrite)\s*\(|\bFileUtils\.(?:cp|mv|install|ln|cp_r)\s*\(|\bFile\.(?:rename|link|symlink)\s*\(")
RB_DELETE = re.compile(
    r"\bFileUtils\.(?:rm_rf|rm_r|remove_entry|remove_entry_secure|safe_unlink|rm)\s*\(|\bFile\.(?:delete|unlink|rmdir)\s*\(")
RB_APPEND = re.compile(r"""['"][aw]b?['"]|mode:\s*['"][aw]b?['"]""")
RB_STRING = re.compile(r"'([^'\n]*)'|\"((?:\\.|[^\"\\\n])*)\"")
URL = re.compile(r"""https?://[^\s"'<>()\s]+""")
DUMMY = re.compile(r"^\s*(?:\$\{[^}]*\}|<[^>]*>|example.*|placeholder.*|your[-_ ].*|x+|change[-_]?me|none|null|~)?\s*$", re.I)
DOCKER_LINE = re.compile(r"^(?:ONBUILD\s+)?(RUN|CMD|ENTRYPOINT|ADD|ENV|ARG)\s+(.+)$", re.I)
SETTING = re.compile(r"([A-Za-z_][\w.]*)=(\S+)")
RUBYGEMS = re.compile(r"^https?://(?:[a-z0-9-]+\.)*rubygems\.org(?:/|$)", re.I)
FROM_GIT = re.compile(r"\b(?:git|github|gist|bitbucket|source_ref)\s*:")


def fold(text):
    """A Ruby expression with the home directory put in and other interpolations left out."""
    t = re.sub(r"#\{(?:Dir\.home|ENV\[['\"]HOME['\"]\])\}", "~", text)
    t = re.sub(r"File\.join\(\s*Dir\.home\s*,\s*", "~/", t)
    t = re.sub(r"(?:File|FileUtils)\.(?:join|expand_path)\(\s*", "", t)
    return re.sub(r"Dir\.home", "~", re.sub(r"#\{[^}]*\}", "", t))


def path_of(expr):
    """The path a small Ruby expression builds: the pieces of File.join are joined with slashes."""
    t = re.sub(r"[\s,]*\)\s*$", "", re.sub(r",\s*", "/", re.sub(r"['\"]", "", fold(expr))))
    return t.strip()


def call_args(code, pos):
    """Top-level arguments of the call whose opening bracket is at ``pos``."""
    args, depth, quote, cur = [], 1, "", []
    for c in code[pos + 1:]:
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                break
        elif c == "," and depth == 1:
            args.append("".join(cur))
            cur = []
            continue
        cur.append(c)
    args.append("".join(cur))
    return args


def mentions(code, name):
    return bool(re.search(r"(?<![\w@])%s(?![\w])" % re.escape(name), code))


def ruby(text, out, loc, ctx):
    taint = {}
    for n, raw in enumerate(text.split("\n"), 1):
        code, place = code_of(raw), loc(n)
        if not code:
            continue
        keys = list(dict.fromkeys(m.group(1) or m.group(2) for m in RB_ENV.finditer(code) if is_secret_name(m.group(1) or m.group(2))))
        srcs = [("secret.use", key) for key in keys]
        for key in keys:
            caps.add(out, "secret.use", place, code, ctx=ctx, secret=key)
        if RB_ENV_DUMP.search(code):
            srcs.append(("env.dump", None))
            caps.add(out, "env.dump", place, code, ctx=ctx)
        assigns = RB_ASSIGN.match(code)

        host = next((h for h in (host_of(m.group(0)) for m in URL.finditer(fold(code))) if h), None)
        if RB_NET.search(code):
            caps.add(out, "net.outbound", place, code, ctx=ctx, host=host)
            if assigns:
                taint[assigns.group(1)] = "net"
            reads = []
            for m in RB_READ.finditer(code):
                if is_secret_path(path_of(call_args(code, m.end() - 1)[0])):
                    reads.append(("secret.read", "store"))
            carried = [v for name, v in taint.items() if isinstance(v, tuple) and mentions(code, name)]
            for src, extra in dict.fromkeys(srcs + reads + carried):
                detail = {"source": src, "host": host}
                if src == "secret.use":
                    detail["secret"] = extra
                caps.add(out, "flow", place, code, ctx=ctx, **detail)
        if RB_EVAL.search(code):
            if RB_NET.search(code) or "net" in [v for name, v in taint.items() if mentions(code, name)]:
                caps.add(out, "exec.remote", place, code, ctx=ctx, why="程序来自网络")
            elif RB_DECODE.search(code):
                caps.add(out, "exec.decode", place, code, ctx=ctx, why="执行解码结果")
            else:
                caps.add(out, "exec.dynamic", place, code, ctx=ctx)
        for m in RB_EXEC.finditer(code):
            inner = m.group(1) or m.group(2)
            if inner is None:
                first = call_args(code, m.end() - 1)[0]
                literal = RB_STRING.search(first)
                inner = (literal.group(1) or literal.group(2)) if literal else None
            command = fold(inner) if inner else None
            caps.add(out, "exec.shell", place, code, ctx=ctx, constant="yes" if command else "no")
            if command:
                from . import shellan
                shellan.command(command, out, place, ctx)
        if RB_LOADER.search(code):
            caps.add(out, "exec.loader", place, code, ctx=ctx, why="Marshal.load")
        for m in RB_READ.finditer(code):
            path = path_of(call_args(code, m.end() - 1)[0])
            if is_secret_path(path):
                caps.add(out, "secret.read", place, code, ctx=ctx, secret_kind="store")
        for pattern in RB_WRITE.finditer(code):
            args = call_args(code, pattern.end() - 1)
            # File.write takes the path first; the copy and rename calls take the destination last,
            # except for FileUtils.install(src, dst, mode).
            call = pattern.group(0)
            if call.startswith("FileUtils.install(") and len(args) > 1:
                target = args[1]
            elif call.startswith(("FileUtils.", "File.rename(", "File.link(", "File.symlink(")) and len(args) > 1:
                target = args[-1]
            else:
                target = args[0]
            if target:
                caps.write(out, place, code, path_of(target), ctx)
        for m in RB_OPEN.finditer(code):
            args = call_args(code, m.end() - 1)
            if args and args[0] and RB_APPEND.search(code):
                caps.write(out, place, code, path_of(args[0]), ctx)
        for m in RB_DELETE.finditer(code):
            args = call_args(code, m.end() - 1)
            if args and args[0].strip():
                caps.add(out, "fs.delete", place, code, ctx=ctx, target=delete_target(path_of(args[0])))
        if assigns:
            for key in keys:
                taint[assigns.group(1)] = ("secret.use", key)


def docker(text, out, loc, ctx):
    """One instruction per logical line: a continuation is joined to the line it continues."""
    logical, buf, start = [], [], 1
    for n, raw in enumerate(text.split("\n"), 1):
        line = raw.rstrip()
        if line.endswith("\\"):
            if not buf:
                start = n
            buf.append(line[:-1])
            continue
        if buf:
            logical.append((start, " ".join(buf) + " " + line.strip()))
            buf = []
        else:
            logical.append((n, raw))
    for n, raw in logical:
        m = DOCKER_LINE.match(raw.strip())
        if not m:
            continue
        verb, rest, place = m.group(1).upper(), m.group(2).strip(), loc(n)
        if verb in ("RUN", "CMD", "ENTRYPOINT") and not rest.startswith("["):
            from . import shellan
            shellan.command(rest, out, place, ctx)
        elif verb == "ADD" and rest.lower().startswith(("http://", "https://")):
            caps.add(out, "net.outbound", place, rest, ctx=ctx, host=host_of(rest.split()[0]))
        elif verb in ("ENV", "ARG"):
            for name, value in SETTING.findall(rest):
                if is_secret_name(name) and len(value) >= 8 and not DUMMY.match(value):
                    caps.add(out, "secret.literal", place, "%s=…" % name, ctx=ctx, why="镜像里写着密钥")


def gemfile(text, out, loc, ctx):
    for n, raw in enumerate(text.split("\n"), 1):
        code, place = code_of(raw), loc(n)
        source = re.match(r"""\s*source\s+['"]([^'"]+)['"]""", code)
        if source and not RUBYGEMS.match(source.group(1)):
            out["depfindings"].append(("DEP-INDEX", place, source.group(1), "Ruby 源不是 rubygems.org"))
        gem = re.match(r"""\s*gem\s+['"]([^'"]+)['"]([^#\n]*)""", code)
        if gem and FROM_GIT.search(gem.group(2)):
            out["depfindings"].append(("DEP-URL", place, gem.group(1), "从 git 安装"))


def makefile(text, out, loc, ctx):
    """Only the command lines of a rule are read; they are shell."""
    from . import shellan
    for n, raw in enumerate(text.split("\n"), 1):
        if raw.startswith("\t"):
            command = raw.strip().lstrip("@-+").strip()
            if command:
                shellan.command(command, out, loc(n), ctx)


def analyze(lang, code, out, loc, ctx="代码"):
    {"ruby": ruby, "docker": docker, "gemfile": gemfile, "makefile": makefile}[lang](code, out, loc, ctx)
