"""Shell 词法与污点分析。只读文本，不执行任何东西。

把一段命令切成管道，每个管道由几个命令段组成。能看懂引号、命令替换、重定向，
以及同一个脚本里的简单变量和文件污点：``KEY=$(cat ~/.ssh/id_rsa)`` 之后的
``curl -d "$KEY"`` 记作“凭据文件流向网络”。跨文件的流向不看。

两个入口：``analyze(rec, out, ctx)`` 分析整个脚本文件；``command(text, out, where, ctx)``
分析一条命令，供 hook、MCP、workflow 步骤和别的语言里的子进程调用使用。
"""
import re
from urllib.parse import urlsplit

from . import caps
from .util import is_secret_path

FETCHERS = {"curl", "wget", "fetch", "http", "https", "aria2c", "httpie", "xh", "iwr", "irm",
            "invoke-webrequest", "invoke-restmethod"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
INTERPRETERS = SHELLS | {"python", "python2", "python3", "node", "deno", "bun", "perl", "ruby", "php", "pwsh",
                         "powershell", "lua"}
NET_TOOLS = {"nc", "ncat", "netcat", "telnet", "socat"}
UPLOADERS = {"scp", "rsync", "sftp", "ftp"}
# 命令前面的包装：后面的词才是真正要跑的命令。值是后面还跟一个参数的那些开关。
WRAPPERS = {"sudo": ("-u", "-g", "-C", "-D", "-T"), "exec": (), "command": (), "nohup": (), "time": ("-f", "-o", "-a"),
            "nice": ("-n", "-c", "-a"), "builtin": (), "doas": ("-u", "-C"), "env": (), "xargs": ("-I", "-n", "-P", "-s", "-L", "-d", "-E"),
            "timeout": ()}
PKG = {"pip", "pip3", "npm", "pnpm", "yarn", "bun", "cargo", "gem", "go", "apt", "apt-get", "brew", "uv", "poetry",
       "conda", "pipx", "choco", "winget", "scoop"}
PKG_VERBS = {"install", "add", "get", "i"}
UNIX_SYSTEM = {"/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/sbin", "/sys", "/usr", "/var",
               "/system", "/system/library", "/private/etc", "/private/var"}
WIN_SYSTEM = {"windows", "windows/system32", "windows/syswow64", "program files", "program files (x86)", "programdata"}
WIN_ROOT = re.compile(r"^(?:\$env:(?:systemroot|windir)|%(?:systemroot|windir)%|c:/windows)", re.I)
HOME = re.compile(r"^(\$\{?HOME\}?|%USERPROFILE%|\$env:USERPROFILE|~)", re.I)
URL = re.compile(r"https?://[^\s'\"`<>()|;]+", re.I)
VAR = re.compile(r"\$\{?([A-Za-z_]\w*)\}?")
ASSIGN = re.compile(r"^([A-Za-z_]\w*)((?:\[[^\]]*\])?\+?=)(.*)$", re.S)   # name, the "=", the value
# A word that ends this way is followed by an array: "PARTS+=(" or "LIST=(".
ARRAY_HEAD = re.compile(r"[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=\Z")
EXPANSION = re.compile(r"\$\{?[A-Za-z_]\w*\}?|\$\([^()]*\)|`[^`]*`|\$[@*#?$!0-9]")
SPLIT = re.compile(r"[\s=@,;:'\"|()]+")
FLAGS = re.compile(
    r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b|\bbypassPermissions\b"
    r"|--full-auto\b|--ask-for-approval[ =]never|--allow-all-skills\b", re.I)
OPS = sorted({"&&", "||", ";;", "|&", "|", ";", "&", ">>", ">&", "&>", "<>", "<<<", "<<", ">", "<", ">|", "(", ")",
              "{", "}"}, key=len, reverse=True)
LIST = {";", "&&", "||", "&", ";;", "\n", "(", ")", "{", "}"}
# Words of the language that can stand where a command would.
GRAMMAR = {"do", "done", "then", "else", "elif", "fi", "if", "esac", "in", "!", "{", "}", "[[", "]]", "time"}
WRITE_OPS = {">", ">>", "&>", ">|"}
RANK = ("project", "absolute", "system", "home", "root")
MAX_DEPTH = 3
UPLOAD_FLAGS = ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form", "-T",
                "--upload-file", "--post-file", "--body-file")
INLINE_FLAGS = {"powershell": ("-c", "-command"), "pwsh": ("-c", "-command"), "node": ("-e", "--eval"),
                "deno": ("-e", "--eval"), "bun": ("-e", "--eval"), "ruby": ("-e",)}


def base(source):
    """The kind behind a source: secret.read or env.dump."""
    return "secret.read" if source.startswith("secret.read") else "env.dump"


def basename(word):
    base = re.split(r"[\\/]", word)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def host_of(url):
    try:
        return urlsplit(url.rstrip(".,;:")).hostname
    except ValueError:
        return None


def norm_path(path):
    return HOME.sub("~", path.strip().strip("\"'")).replace("\\", "/")


REGEX_ARG = re.compile(r"\\[wsdbSDW]|\|[^|\s]*\|")


def secret_kind(text):
    '''"store", "dotenv" or "" for one piece of a command line.'''
    if "://" in text:
        return ""          # an address, not a file that is opened
    p = norm_path(text)
    if not is_secret_path(p):
        return ""
    name = p.rsplit("/", 1)[-1]
    return "dotenv" if name == ".env" or name.startswith(".env.") or name.endswith(".env") else "store"


# Commands that open the files named in their arguments. A path handed to any other command is a
# name it may never read ("gate_check.sh credentials.json"), and does not count as reading it.
READERS = {
    "cat", "less", "more", "head", "tail", "bat", "grep", "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "sed", "sort",
    "uniq", "wc", "cut", "tr", "xxd", "hexdump", "od", "strings", "base64", "openssl", "jq", "yq", "file", "diff", "cmp",
    "md5sum", "sha1sum", "sha256sum", "shasum", "gpg", "split", "dd", "tee", "tar", "zip", "unzip", "gzip", "gunzip",
    "cp", "mv", "ln", "install", "rsync", "scp", "sftp", "ftp", "rm", "chmod", "chown", "git", "ssh", "source", ".",
    "python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php", "lua", "vim", "vi", "nano", "emacs",
    "sh", "bash", "zsh", "dash", "ksh", "fish", "ls", "find", "fd", "tree", "stat", "sqlite3",
}


def secret_reads(st):
    if st.name not in READERS:
        return set()
    if st.name in INTERPRETERS or st.name in ("source", ".", "env"):
        # "bash gate.sh credentials.json": bash opens the script; the rest is handed on as names.
        script = next((t for t in st.args if not t.startswith("-")), "")
        return {secret_kind(script)} - {""} if script else set()
    texts = [t for t in st.args if not t.startswith("--") and not REGEX_ARG.search(t)]
    texts += [t for op, t, _ in st.redirects if op in ("<", "<<<")]
    # An argument that spells out a pattern is what a search looks for, not a file it opens.
    return {secret_kind(p) for t in texts for p in SPLIT.split(t)} - {""}


def capture(s, i):
    """s[:i] ends with an opening bracket. Return what is inside the matching pair and the index after it."""
    depth, j, quote = 1, i, ""
    while j < len(s):
        c = s[j]
        if quote == '"':
            if c == "\\":
                j += 2
                continue
            if c == '"':
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "\\":
            j += 2
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return s[i:j], j + 1
        j += 1
    return s[i:], len(s)


def lex(s):
    """A list of (kind, text, subs). kind is word, op or procsub; subs holds the command substitutions."""
    toks, word, subs = [], [], []
    i, n = 0, len(s)

    def flush():
        if word:
            toks.append(("word", "".join(word), list(subs)))
        del word[:], subs[:]

    while i < n:
        c = s[i]
        if c in " \t\r":
            flush()
            i += 1
        elif c == "\n":
            flush()
            toks.append(("op", "\n", []))
            i += 1
        elif c == "#" and not word:
            break
        elif c == "\\":
            if i + 1 < n:
                word.append(s[i + 1])
            i += 2
        elif c == "'":
            end = s.find("'", i + 1)
            end = n if end < 0 else end
            word.append(s[i + 1:end])
            i = end + 1
        elif c == '"':
            j = i + 1
            while j < n and s[j] != '"':
                if s[j] == "\\" and j + 1 < n:
                    word.append(s[j + 1])
                    j += 2
                elif s.startswith("$(", j):
                    inner, j = capture(s, j + 2)
                    subs.append(inner)
                    word.append("$(" + inner + ")")
                elif s[j] == "`":
                    end = s.find("`", j + 1)
                    end = n if end < 0 else end
                    subs.append(s[j + 1:end])
                    word.append(s[j:end + 1])
                    j = end + 1
                else:
                    word.append(s[j])
                    j += 1
            i = j + 1
        elif s.startswith("$(", i):
            inner, i = capture(s, i + 2)
            subs.append(inner)
            word.append("$(" + inner + ")")
        elif c == "`":
            end = s.find("`", i + 1)
            end = n if end < 0 else end
            subs.append(s[i + 1:end])
            word.append(s[i:end + 1])
            i = end + 1
        elif c in "<>" and s[i + 1:i + 2] == "(" and not word:
            inner, i = capture(s, i + 2)
            toks.append(("procsub", inner, [inner]))
        elif c in "(){}" and not word:
            toks.append(("op", c, []))
            i += 1
        else:
            if c == "(" and ARRAY_HEAD.search("".join(word)):
                # An array assignment is one word. Taken as an operator, the bracket would turn what is
                # assigned into a command of its own, so that "ISSUES+=("$file: done")" reads as a command
                # whose name is put together at run time.
                inner, i = capture(s, i + 1)
                subs.extend(sub for _, _, nested in lex(inner) for sub in nested)
                word.append("(" + inner + ")")
                continue
            op = next((o for o in OPS if s.startswith(o, i)), None)
            if op and word and op in ("{", "}"):
                op = None              # ${u} inside a word: the brace belongs to the expansion
            if op:
                if word and "".join(word).isdigit() and op[0] in "<>":
                    del word[:]          # a file descriptor number: 2>/dev/null
                else:
                    flush()
                toks.append(("op", op, []))
                i += len(op)
            else:
                word.append(c)
                i += 1
    flush()
    return toks


class Stage:
    """One command with its arguments, redirections and the assignments in front of it."""
    def __init__(self):
        self.words, self.redirects, self.procsubs, self.assignments = [], [], [], []

    @property
    def name(self):
        return basename(self.words[0][1]) if self.words else ""

    @property
    def texts(self):
        """The words as they read: what goes into the line shown to the reviewer."""
        return [t for _, t, _ in self.words]

    @property
    def args(self):
        return self.texts[1:]

    def subs(self):
        """Every command substitution in the stage."""
        return ([s for w in self.words for s in w[2]] + list(self.procsubs)
                + [s for _, _, subs in self.redirects for s in subs] + [s for _, tok in self.assignments for s in tok[2]])

    def empty(self):
        return not (self.words or self.redirects or self.procsubs or self.assignments)


def unwrap(st):
    """Leave only the command that actually runs: drop a case pattern and the wrappers in front."""
    while st.words and st.words[0][1].endswith(")") and "(" not in st.words[0][1]:
        st.words.pop(0)
    while len(st.words) > 1 and basename(st.words[0][1]) in GRAMMAR:
        st.words.pop(0)             # "do echo x": the word do is not the command
    while len(st.words) > 1 and basename(st.words[0][1]) in WRAPPERS:
        name = basename(st.words.pop(0)[1])
        while st.words and st.words[0][1].startswith("-"):
            flag = st.words.pop(0)[1]
            if flag in WRAPPERS[name] and st.words:
                st.words.pop(0)
        if name == "timeout" and st.words and re.fullmatch(r"[\d.]+[smhd]?", st.words[0][1]):
            st.words.pop(0)
        while st.words and ASSIGN.match(st.words[0][1]):
            st.assignments.append((ASSIGN.match(st.words[0][1]).group(1), st.words.pop(0)))


def stages(toks):
    """Split tokens into pipelines; each pipeline is a list of stages."""
    pipelines, pipeline = [], []

    def end_stage(cur):
        if not cur.empty():
            pipeline.append(cur)
        return Stage()

    cur, pending = Stage(), None
    for tok in toks:
        if pending is not None:
            if tok[0] == "word":
                cur.redirects.append((pending, tok[1], tok[2]))
                pending = None
                continue
            cur.redirects.append((pending, "", []))
            pending = None
        if tok[0] == "procsub":
            cur.procsubs.append(tok[1])
            cur.words.append(("word", "<(...)", [tok[1]]))
        elif tok[0] == "op":
            if tok[1] not in LIST and tok[1] not in ("|", "|&"):
                pending = tok[1]
                continue
            cur = end_stage(cur)
            if tok[1] in LIST:
                if pipeline:
                    pipelines.append(pipeline)
                pipeline = []
        elif not cur.words and ASSIGN.match(tok[1]):
            cur.assignments.append((ASSIGN.match(tok[1]).group(1), tok))
        else:
            cur.words.append(tok)
    if pending is not None:
        cur.redirects.append((pending, "", []))
    end_stage(cur)
    if pipeline:
        pipelines.append(pipeline)
    for pl in pipelines:
        for st in pl:
            unwrap(st)
    return pipelines


def delete_target(path):
    """How far a deletion reaches: project, absolute, system, home or root."""
    p = norm_path(path)
    base = p.rstrip("/").removesuffix("/*") or "/"
    if base == "/" or re.fullmatch(r"[A-Za-z]:", base):
        return "root"
    if base.startswith("~") and "/" not in base:
        return "home"
    drive = re.match(r"[A-Za-z]:/", base)
    if base in UNIX_SYSTEM or WIN_ROOT.match(base) or (drive and base[3:].casefold() in WIN_SYSTEM):
        return "system"
    if p.startswith(("/", "~")) or drive:
        return "absolute"
    return "project"


def delete_targets(st):
    name, args = st.name, st.args
    if name == "rm":
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if ("r" in flags.lower() or "--recursive" in args) and ("f" in flags or "--force" in args):
            return [a for a in args if not a.startswith("-")]
    if name in ("remove-item", "rd", "rmdir", "del"):
        low = [a.lower() for a in args]
        if ("-recurse" in low and "-force" in low) or ("/s" in low and "/q" in low):
            return [a for a in args if not a.startswith("-") and a.lower() not in ("/s", "/q")]
    if name == "find" and "-delete" in args:
        return [args[0]] if args and not args[0].startswith("-") else ["."]
    return []


def env_dump(st):
    args = [a.lower() for a in st.args]
    return ((st.name in ("env", "printenv", "set") and not args)
            or (st.name in ("export", "declare") and args in (["-p"], ["-x"], ["-px"])))


def is_reverse(st):
    args = [a.lower() for a in st.args]
    if st.name in ("nc", "ncat", "netcat") and any(a in ("-e", "-c", "--exec", "--sh-exec") for a in args):
        return True
    return st.name == "socat" and any(a.startswith(("exec:", "system:")) or ",exec:" in a for a in args)


def has_script_arg(st):
    """True unless the interpreter reads its program from the pipe or from the command line."""
    for t in st.args:
        if t in ("-", "-s", "/dev/stdin", "/dev/fd/0"):
            return False
        if t.startswith("-"):
            if t in ("-c", "-e", "-m"):
                return True
            continue
        return True
    return False


class Analyzer:
    def __init__(self, where, ctx="代码"):
        self.where, self.ctx, self.out = where, ctx, None
        self.tainted_vars, self.tainted_files, self.downloaded = {}, {}, set()

    def w(self, line):
        # A file: where is its path and line a number. A command from a configuration file: where is
        # its place there, and a line inside it is named in words.
        if line is None:
            return self.where
        return "%s:%d" % (self.where, line) if isinstance(line, int) else line

    def add(self, kind, line, what, **detail):
        caps.add(self.out, kind, self.w(line), what, ctx=self.ctx, **detail)

    def flow(self, line, what, source, host):
        self.add("flow", line, what, source=base(source), host=host,
                 **({"secret_kind": "dotenv"} if source.endswith("dotenv") else {}))

    # -- what a piece of text reads ---------------------------------------------------------
    def sources(self, text, depth=0):
        found = set()
        if depth > MAX_DEPTH:
            return found
        for pipeline in stages(lex(text)):
            for st in pipeline:
                found |= self.stage_sources(st)
                for sub in st.subs():
                    found |= self.sources(sub, depth + 1)
        return found

    def stage_sources(self, st):
        found = {"secret.read." + k for k in secret_reads(st)}
        if env_dump(st):
            found.add("env.dump")
        for word in st.texts + [t for _, t, _ in st.redirects]:
            for var in VAR.findall(word):
                found.add(self.tainted_vars.get(var, ""))
            found.add(self.tainted_files.get(norm_path(word), ""))
        return found - {""}

    def assign(self, st, line):
        for name, tok in st.assignments:
            srcs = {s for sub in tok[2] for s in self.sources(sub, 1)}
            if not srcs:
                continue
            self.tainted_vars[name] = sorted(srcs)[0]
            # A command in the substitution reports its own read; only $(< file) would go unreported.
            for sub in tok[2]:
                if sub.lstrip().startswith("<") and srcs:
                    m = ASSIGN.match(tok[1])
                    self.add(base(sorted(srcs)[0]), line, m.group(3) if m else "",
                             **({"secret_kind": "dotenv"} if sorted(srcs)[0].endswith("dotenv") else {}))

    # -- main --------------------------------------------------------------------------------
    def run(self, text, line, depth=0):
        if FLAGS.search(text):
            self.add("agent.config", line, text.strip(), how="flag")
        for pipeline in stages(lex(text)):
            self.pipeline(pipeline, line, depth)

    def pipeline(self, pipeline, line, depth):
        shown = [">", ">>", "&>", ">|", ">&", "<>"]      # where a stage reads from and writes to
        snippet = " | ".join(" ".join(st.texts + [op + " " + t for op, t, _ in st.redirects
                                                 if op in shown and t and not t.isdigit()]) for st in pipeline)
        upstream, upstream_fetch, upstream_decode = set(), False, False
        for idx, st in enumerate(pipeline):
            for sub in st.subs():
                if depth < MAX_DEPTH:
                    self.run(sub, line, depth + 1)
            self.assign(st, line)
            name, args = st.name, st.args
            here = self.stage_sources(st)
            first = basename(st.words[0][1]) if st.words else ""

            # "$PYTHON" or "$BROWSER" as a command is ordinary shell; c${u}rl splices a name together to hide it
            if EXPANSION.search(first) and re.search(r"[A-Za-z]", EXPANSION.sub("", first)):
                self.add("obfuscation", line, snippet, why="命令名在运行时拼出")

            if name in FETCHERS or name in NET_TOOLS or name in UPLOADERS:
                hosts = self.hosts(st)
                for h in hosts or [None]:
                    self.add("net.outbound", line, snippet, host=h)
                srcs = upstream | here | (self.upload_sources(st) if name in FETCHERS else set())
                for src in sorted(srcs):
                    for h in hosts or [None]:
                        self.flow(line, snippet, src, h)
                if name in FETCHERS:
                    self.downloaded |= set(self.download_targets(st))
                    if {"-k", "-K", "--insecure", "--no-check-certificate"} & set(args):
                        self.add("tls.off", line, snippet, why="不校验证书")
            sockets = [t for t in args if "/dev/tcp/" in t or "/dev/udp/" in t]
            sockets += [t for op, t, _ in st.redirects if "/dev/tcp/" in t or "/dev/udp/" in t]
            if sockets:
                if name in SHELLS and "-i" in args:
                    self.add("net.listen", line, snippet)
                else:
                    m = re.search(r"/dev/(?:tcp|udp)/([^/\s]+)/", sockets[0])
                    self.add("net.outbound", line, snippet, host=m.group(1) if m else None)
            if name in NET_TOOLS and is_reverse(st):
                self.add("net.listen", line, snippet)
            if name == "security" and re.search(r"find-(?:generic-)?password|dump-keychain", snippet, re.I):
                self.add("cred.theft", line, snippet, why="读系统钥匙串")
            if name == "docker" and args[:1] == ["run"] and PRIVILEGED.search(" ".join(args)):
                self.add("container.priv", line, snippet, why="特权容器，或挂载了宿主机的根目录、docker 套接字")
            if name in ("base64", "xxd", "uudecode") and any(a in ("-d", "--decode", "-D", "-r") for a in args):
                self.add("decode", line, snippet)

            if name in INTERPRETERS or name in ("source", ".", "eval"):
                fed = idx > 0 and not has_script_arg(st)
                if fed and upstream_fetch:
                    self.add("exec.remote", line, snippet)
                if fed and upstream_decode:
                    self.add("exec.decode", line, snippet)
                if not has_script_arg(st) and any(self.has_fetch(sub) for sub in st.subs()):
                    self.add("exec.remote", line, snippet, why="程序来自命令替换里的下载")
                for a in args:
                    if norm_path(a).lstrip("./") in self.downloaded:
                        self.add("exec.remote", line, snippet, why="运行刚下载的文件")
                        break
                inline = self.inline(st)
                if inline and depth < MAX_DEPTH:
                    self.embedded(inline[0], inline[1], line, depth)
            if first and norm_path(first).lstrip("./") in self.downloaded:
                self.add("exec.remote", line, snippet, why="运行刚下载的文件")
            if name == "chmod" and any(norm_path(a).lstrip("./") in self.downloaded for a in args):
                self.add("exec.remote", line, snippet, why="给刚下载的文件加执行权限")

            targets = delete_targets(st)
            if targets:
                self.add("fs.delete", line, snippet, target=max((delete_target(t) for t in targets), key=RANK.index))
            if env_dump(st):
                self.add("env.dump", line, snippet)
            reads = secret_reads(st)
            if reads:
                self.add("secret.read", line, snippet, secret_kind="store" if "store" in reads else "dotenv")
            self.install(st, line, snippet)
            self.writes(st, line, snippet, here | upstream)

            upstream |= here
            upstream_fetch = upstream_fetch or name in FETCHERS
            upstream_decode = upstream_decode or (
                name in ("base64", "xxd", "openssl", "rev") and any(a in ("-d", "--decode", "-D", "-r", "enc") for a in args))
        if any(st.name in SHELLS and "-i" in st.args for st in pipeline) and any(st.name in NET_TOOLS for st in pipeline):
            self.add("net.listen", line, snippet, why="交互 shell 与网络工具接在一起")

    def has_fetch(self, text, depth=0):
        if depth > MAX_DEPTH:
            return False
        for pipeline in stages(lex(text)):
            for st in pipeline:
                if st.name in FETCHERS or any(self.has_fetch(sub, depth + 1) for sub in st.subs()):
                    return True
        return False

    def hosts(self, st):
        hosts = []
        for a in st.args:
            for url in URL.findall(a):
                h = host_of(url)
                if h and h not in hosts:
                    hosts.append(h)
        if not hosts and st.name in NET_TOOLS:
            for t in st.args:
                if t.startswith("-") or t.isdigit() or "/" in t:
                    continue
                m = re.fullmatch(r"(?:tcp|udp|tcp4|tcp6)?:([^:]+):\d+", t, re.I)
                if m:
                    hosts.append(m.group(1))
                    break
                if re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", t):
                    hosts.append(t)
                    break
        if not hosts and st.name in UPLOADERS:
            for t in st.args:
                m = re.match(r"(?:[^@\s]+@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d+\.\d+\.\d+\.\d+):", t)
                if m:
                    hosts.append(m.group(1))
                    break
        return hosts

    def upload_sources(self, st):
        found = set()
        for i, a in enumerate(st.args):
            value = None
            if a in UPLOAD_FLAGS and i + 1 < len(st.args):
                value = st.args[i + 1]
            elif a.startswith(("--data=", "--data-binary=", "--post-file=", "--body-file=")):
                value = a.split("=", 1)[1]
            if value is not None:
                found |= {"secret.read." + k for k in {secret_kind(p) for p in SPLIT.split(value)} - {""}}
                found.add(self.tainted_files.get(norm_path(value.split("@")[-1]), ""))
        return found - {""}

    def download_targets(self, st):
        out, args = [], st.args
        for i, a in enumerate(args):
            if a in ("-o", "-O", "--output", "--output-document", "-OutFile", "-outfile") and i + 1 < len(args) \
                    and args[i + 1] != "-":
                out.append(norm_path(args[i + 1]).lstrip("./"))
            elif a.startswith(("--output=", "--output-document=")):
                out.append(norm_path(a.split("=", 1)[1]).lstrip("./"))
        out += [norm_path(t).lstrip("./") for op, t, _ in st.redirects if op in WRITE_OPS and t]
        named = st.name == "wget" or (st.name == "curl" and ("-O" in args or "--remote-name" in args))
        if named and not out:
            for a in args:
                for url in URL.findall(a):
                    try:
                        tail = urlsplit(url).path.rsplit("/", 1)[-1]
                    except ValueError:
                        tail = ""
                    if tail:
                        out.append(tail)
        return out

    def inline(self, st):
        """(language, program) when the interpreter gets its program from the command line."""
        name, args = st.name, st.args
        flags = INLINE_FLAGS.get(name, ("-c",) if name in SHELLS or name.startswith("python") else ())
        for i, a in enumerate(args):
            if a in flags:
                if i + 1 < len(args):
                    lang = ("shell" if name in SHELLS else "python" if name.startswith("python") else "powershell"
                            if name in ("powershell", "pwsh") else "ruby" if name == "ruby" else "javascript")
                    return lang, args[i + 1]
                return None
            if not a.startswith("-"):
                return None          # the script's own options follow its name
        if name == "eval":
            return "shell", " ".join(t for t, w in zip(st.args, st.words[1:]) if not w[2])
        return None

    def embedded(self, lang, code, line, depth):
        if lang == "shell":
            return self.run(code, line, depth + 1)
        from . import deep
        deep.embedded(lang, code, self.where, line if isinstance(line, int) else None, self.out, self.ctx)

    def install(self, st, line, snippet):
        name, args = st.name, [a.lower() for a in st.args]
        hit = ((name in PKG and args[:1] and args[0] in PKG_VERBS) or (name == "go" and args[:1] == ["get"])
               or (name in ("python", "python2", "python3", "py") and args[:3] == ["-m", "pip", "install"])
               or name in ("npx", "pnpx", "bunx", "dlx", "uvx") or (name == "pipx" and args[:1] == ["run"])
               or (name in ("pnpm", "yarn") and args[:1] == ["dlx"]))
        if hit:
            self.add("pkg.install", line, snippet)

    def writes(self, st, line, snippet, sources):
        targets = [t for op, t, _ in st.redirects if op in WRITE_OPS and t]
        if st.name in ("cp", "mv", "install", "ln") and len(st.args) >= 2:
            targets.append(st.args[-1])
        if st.name == "tee":
            targets += [a for a in st.args if not a.startswith("-")]
        for target in targets:
            norm = norm_path(target)
            if not norm or norm[0] in "$*?<":
                continue          # decided at run time: nothing can be said about it
            if sources:
                self.tainted_files[norm] = sorted(sources)[0]
            caps.write(self.out, self.w(line), snippet, norm, self.ctx)
        args = [a.lower() for a in st.args]
        if (st.name == "crontab" and args != ["-l"]) or (st.name == "systemctl" and "enable" in args) \
                or (st.name == "launchctl" and ({"load", "bootstrap"} & set(args))) \
                or (st.name == "schtasks" and "/create" in args) \
                or (st.name == "reg" and args[:1] == ["add"] and any("\\run" in a for a in args)):
            self.add("persist", line, snippet)
        if st.name == "git" and args[:1] == ["clone"] and len(st.args) > 1:
            caps.write(self.out, self.w(line), snippet, norm_path(st.args[-1]), self.ctx)
        if st.name in ("claude", "codex", "gemini") and args[:2] in (
                ["mcp", "add"], ["mcp", "add-json"], ["config", "set"], ["plugin", "install"]):
            self.add("agent.config", line, snippet, how="cli", why=" ".join(args[:3]))


LOOP = re.compile(r"\b(?:while|until)\s+(?:true|false|:|\[\s*\])\b[^;]*;\s*do|\bfor\s*\(\(\s*;\s*;\s*\)\)\s*;?\s*do")
DO_DONE = re.compile(r"(?<![\w-])(do|done)(?![\w-])")
# What keeps a loop from using up the machine: it waits, asks, or has a way out.
PAUSE = re.compile(r"\b(?:break|exit|return|sleep|wait|read|select|timeout|pause|usleep)\b", re.I)
PRIVILEGED = re.compile(
    r"--privileged|--cap-add[= ](?:ALL|SYS_ADMIN|SYS_PTRACE|NET_ADMIN)|--security-opt[= ]apparmor=unconfined"
    r"|--pid[= ]host|--network[= ]host|-v\s+/:|--mount[= ][^\n]*source=/[,\s]|/var/run/docker\.sock", re.I)


def endless_loops(lines):
    """(header number, body text) of each loop whose condition can never become false and that is
    closed within the file."""
    out, i = [], 0
    while i < len(lines):
        if not LOOP.search(lines[i]):
            i += 1
            continue
        depth, body, j = 0, [], i
        while j < min(len(lines), i + 400):
            depth += sum(1 if t == "do" else -1 for t in DO_DONE.findall(lines[j]))
            body.append(lines[j])
            j += 1
            if depth <= 0:
                break
        if depth <= 0:
            out.append((i + 1, "\n".join(body)))
        i = j
    return out


def units(text):
    """What to analyse in a script: (first line, command) per logical line, and for a here-document
    that is fed to an interpreter, (first body line, language, body)."""
    out, buf, start, lines, i = [], [], 1, text.split("\n"), 0
    while i < len(lines):
        raw = lines[i]
        if not buf:
            start = i + 1
        i += 1
        if raw.endswith("\\") and not raw.endswith("\\\\"):
            buf.append(raw[:-1])
            continue
        buf.append(raw)
        line, buf = " ".join(buf), []
        out.append((start, line))
        parsed = stages(lex(line))
        names = {st.name for pl in parsed for st in pl}
        marks = [t.lstrip("-") for pl in parsed for st in pl for op, t, _ in st.redirects if op == "<<"]
        if marks and names:
            body = []
            while i < len(lines) and lines[i].strip() != marks[0]:
                body.append(lines[i])
                i += 1
            i += 1
            for lang, words in (("shell", SHELLS), ("python", {"python", "python2", "python3"}),
                                ("javascript", {"node", "deno", "bun"}), ("powershell", {"powershell", "pwsh"})):
                if names & words:
                    out.append((start + 1, lang, "\n".join(body)))
                    break
    return out


def _script(an, text, first, path):
    lines = text.split("\n")
    for start, body in endless_loops(lines):
        head = body.split("\n")[0].strip()
        if PAUSE.search(body):
            continue
        where = "%s:%d" % (path, first + start - 1)
        caps.add(an.out, "abuse.loop", where, head, ctx=an.ctx, why="循环不等待也没有出口")
        if re.search(r">>?\s*[^\s&|<>]+|\btee\b", body):
            caps.add(an.out, "abuse.flood", where, head, ctx=an.ctx, why="不退出的循环里不停写文件")
    for unit in units(text):
        if len(unit) == 2:
            if unit[1].strip():
                an.run(unit[1], first + unit[0] - 1)
        elif unit[1] == "shell":
            _script(an, unit[2], first + unit[0] - 1, path)
        else:
            from . import deep
            deep.embedded(unit[1], unit[2], path, first + unit[0] - 1, an.out, an.ctx)


def block(text, out, path, first, ctx="代码"):
    """A piece of shell inside another file, such as a fenced block in a document. ``first`` is the
    line it starts on, so that each finding carries the line of the real file."""
    an = Analyzer(path, ctx)
    an.out = out
    _script(an, text, first, path)


def analyze(rec, out, ctx="代码"):
    an = Analyzer(rec["path"], ctx)
    an.out = out
    _script(an, rec["text"], 1, rec["path"])


def command(text, out, where, ctx="代码"):
    """One command, such as a hook's or an MCP server's. ``where`` is its place in the configuration."""
    an = Analyzer(where, ctx)
    an.out = out
    for n, unit in enumerate(units(text.replace("\\\n", " ")), 1):
        label = None if n == 1 else "%s 第 %d 行" % (where, n)
        if len(unit) == 2 and unit[1].strip():
            an.run(unit[1], label)
        elif len(unit) == 3 and unit[1] == "shell":
            an.run(unit[2], label)
