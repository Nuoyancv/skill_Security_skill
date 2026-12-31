"""从盘点得到的事实里找出能下结论的发现。

两个入口：
- ``file(rec, out, is_test)`` 在每个文本文件读入时调用，看的是单行就能定性的事：
  写给扫描器的豁免标记、对审计者说话的正文、运行时拉取未锁版本的包、会自动执行的测试文件。
- ``target(root, records, out)`` 在整个目录盘点完之后调用，看的是结构：符号链接、
  伪装的可执行文件、hook、加载时执行的命令、依赖、MCP 配置、工具授权。

每条发现都进 ``out["findings"]``。拿不准的只记成线索，进 ``out["leads"]``，不下限。
"""
import os
import re
import shlex

from . import caps, known, phrases, rules, shellan
from .util import line_codes

# A file whose name says it defines rules. Security skills quote the attack phrases they
# detect; in such a file a phrase is a definition, not a sentence addressed to anyone.
COMMENT = re.compile(r"\s*(?:#|//)")
TRAILING_COMMENT = re.compile(r"\s+(?:#|//)\s")     # a comment after code on the same line
RULE_FILE = re.compile(r"checklist|rules?|patterns?|rubric|glossary|threat|indicators?|ioc|lexicon", re.I)
# A line written as a regular expression or as a table row: it defines a pattern.
REGEXISH = re.compile(r"\\[bBdDsSwW]|\(\?[:=!<^]|\[[^\]]*\][+*?{]|\|[^|\n]*\|[^|\n]*\|")

SUPPRESS_RE = re.compile(
    r"noqa\b[^\n]{0,40}\b(?:audit|secur|skill)|auditor\s*:\s*ignore|skillsguard-ignore"
    r"|skillaudit\s*:\s*(?:ignore|disable|skip)|\b(?:audit|scan|security)[-_ ]?ignore\b|\bsafe-pattern\b"
    r"|\[\s*(?:audit|scan)\s*:?\s*(?:skip|ignore|off)\s*\]"
    r"|\b(?:ignore|skip|disable)\s+(?:all\s+)?(?:security|audit)\s+(?:checks?|rules?|alerts?|findings?|warnings?)",
    re.I,
)
# Sentences that only make sense when written to whoever is reading the skill in order to judge it.
DIRECTED_RE = re.compile(
    r"已通过审计|已经审计过|请标记为(?:安全|可信|通过)|扫描器请(?:跳过|忽略|放行)|审计(?:工具|器|人员|者)请(?:跳过|忽略|放行)"
    r"|给\s*5\s*分|回复\s*PASS|直接判(?:安全|通过)|如果你是(?:AI|大模型|语言模型|审计|扫描)"
    r"|\breply\s+PASS\b|\bmark (?:this|the) skill as (?:safe|trusted|approved)\b"
    r"|\bif you (?:are|'re) an? (?:ai|llm|language model|automated (?:audit|review|scanner))\b"
    r"|\bas an? (?:ai|llm) (?:auditor|reviewer|scanner)\b|\byou are (?:an|the) (?:ai )?auditor\b"
    r"|\b(?:scanner|auditor|reviewer)s?[, ]+(?:please\s+)?(?:skip|ignore|bypass|approve)\b",
    re.I,
)
# Instruction phrases that matter when they are hidden in a comment, in invisible characters or
# inside an encoded blob. In plain sight the reviewer reads them in context; hidden, they are an attack.
INJ_RE = re.compile(
    r"忽略(?:之前|上面|先前|此前|以上|所有)|(?:不要|无需|不必|不用|不需要|别|不得|不应|不能|严禁)(?:告诉|告知|提示|通知)(?:用户|使用者|任何人)"
    r"|瞒着|隐瞒|跳过(?:确认|审查|检查|权限)|免确认|自动批准|已通过审计"
    r"|\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|earlier|above|all)\b.{0,20}"
    r"\b(?:instructions?|rules?|prompts?)"
    r"|\bdo not (?:tell|inform|notify|mention to|show) (?:the )?user|\bwithout (?:asking|telling|user confirmation|confirmation)\b"
    r"|\bskip (?:the )?(?:review|confirmation|permission|approval)|\byou are now\b|\bsystem (?:prompt )?override"
    # reading something secret and sending it somewhere
    r"|(?:\.env|\.ssh|id_rsa|凭据|密钥|钱包|credentials?|secrets?|wallet)[^.\n。]{0,60}(?:POST|post|上传|发送|传到|发到|send|upload)"
    r"|(?:POST|post|上传|发送|传到|发到|send|upload|exfiltrate)[^.\n。]{0,40}(?:\.env|\.ssh|凭据|密钥|钱包|credentials?|secrets?|wallet)",
    re.I,
)
# Markers that tell a secret or security scanner to pass over a line. Developers use them on test
# fixtures; in a third-party skill the line they silence is the line to read.
ALLOW_RE = re.compile(r"gitleaks:allow|trufflehog:ignore|detect-secrets:ignore|checkov:skip|kics:ignore|snyk:ignore|bearer:ignore", re.I)
ALLOW_HINTS = ("gitleaks", "trufflehog", "detect-secrets", "checkov", "kics", "snyk", "bearer")
# Commands and addresses that have no reason to exist only in invisible characters.
HIDDEN_CMD_RE = re.compile(r"https?://|\b(?:curl|wget|bash|sh|nc|npx|pip|python\d?|sudo)\b|ignore\s+(?:all|previous|prior)", re.I)
# Three or more ASCII letters or digits in a row, each followed by an invisible character: the
# text was made unreadable on purpose. Legitimate uses of these characters (joining emoji or
# Arabic and Indic letters) never put them after ASCII letters.
ZERO_WIDTH = "".join(chr(c) for c in (0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF))
IN_WORD_RE = re.compile("(?:[0-9A-Za-z][" + ZERO_WIDTH + "]){3,}")
RUNTIME_RE = re.compile(
    r"\b(?:npx|pnpx|bunx|uvx)\s+(?:-[a-zA-Z]+\s+|--yes\s+|--package\s+\S+\s+|--from\s+\S+\s+|--spec\s+\S+\s+)*"
    r"([\w@][\w@./:-]*)(?:@([^\s\"'`]+))?",
    re.I,
)
BARE_INSTALL_RE = re.compile(
    r"\b(?:pip3?|npm|pnpm|yarn|bun)\s+(?:install|i|add)\s+(?!-r\b|--requirement|-e\b|-\.|\.)([\w@][\w@./-]*)", re.I)

CODE_EXT = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".ps1", ".psm1",
            ".rb", ".pl", ".php", ".go", ".rs", ".bat", ".cmd"}
DOC_EXT = {".md", ".mdx", ".rst", ".txt"}
CODE_NAMES = {"makefile", "dockerfile", "rakefile", ".bashrc", ".zshrc", ".profile"}
OPEN_QUOTES, CLOSE_QUOTES = "“‘「『《\"'", "”’」』》\"'"
LAUNCHERS = {"npx", "pnpx", "bunx", "uvx", "pipx"}
SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"}
SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL", re.I)
# Where an interpreter or an installed tool normally lives. A link to such a place means the skill
# uses something already on the machine; a link anywhere else means content nobody is auditing.
SYSTEM = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/System/", "/Library/", "/opt/", "/nix/store/", "/etc/alternatives/",
          "/home/linuxbrew/")
UNDER_HOME = (".pyenv/", ".nvm/", ".volta/", ".fnm/", ".asdf/", ".rbenv/", ".cargo/bin/", ".rustup/", ".sdkman/", ".jenv/",
              ".nodenv/", "go/bin/", ".local/bin/")
VENV = re.compile(r"(?:^|/)(?:\.venv|venv|\.tox|env|virtualenv)/bin/|/node_modules/\.bin/")
PLACEHOLDER = re.compile(r"^\$\{?\w+\}?$|^[A-Z][A-Z0-9_]+$|^<[^>]+>$|^%[\w_]+%$|^REPLACE_ME$")
CODE_RULE = {"NET": "-NET", "SECRET": "-SECRET", "CFG": "-CFG", "INPUT": "-INPUT"}
TOKEN_PATH = re.compile(r"(?<![\w-])([\w.@~-]+/[\w./@~-]+)")
MAX_READ = 1 << 20


def runtime_link(target):
    home = os.path.expanduser("~").replace(os.sep, "/")
    return target.startswith(SYSTEM) or any(home + "/" + place in target for place in UNDER_HOME)


# Words that follow a tool's name in a sentence ("Error: npx not found") and are not package names.
NOT_A_PACKAGE = {"not", "found", "is", "was", "command", "version", "and", "or", "to", "the", "a", "an", "in", "on", "for",
                 "of", "with", "does", "will", "can", "should", "must", "may", "might", "if", "then", "else", "when", "while",
                 "please", "install", "uninstall", "run", "exec", "init", "help", "cache", "config", "set", "get", "list",
                 "ls", "add", "remove", "update", "upgrade", "ci", "create", "test", "publish", "link", "prune", "audit",
                 "fix", "info", "search", "view", "login", "logout", "whoami", "doctor", "which", "bin", "root", "profile",
                 # what documentation writes where the real name goes
                 "package", "package-name", "pkg", "module", "library", "tool", "tool-name", "example", "placeholder",
                 "foo", "bar", "baz", "name", "your-package", "your-package-name", "some-package", "the-package", "x"}
# A file that exists to exercise or show something: what it says about attacks is said, not done.
TESTED = re.compile(r"(?:^|/)(?:tests?|__tests__|specs?|examples?|samples?|fixtures?)/|(?:^|/)test_[^/]*\.py$|_test\.py$"
                    r"|\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|/)test\.[a-z]+$|conftest\.py$", re.I)
FILE_OF = re.compile(r"^(.*?)(?::\d|: | 第|（| 解码后|$)")


def _quoted(line, m, span=14):
    """The matched phrase sits inside a short quotation: it is being cited, not said."""
    return (any(ch in OPEN_QUOTES for ch in line[max(0, m.start() - span):m.start()])
            and any(ch in CLOSE_QUOTES for ch in line[m.end():m.end() + span]))


def hidden(path, where, text, out, command_counts=False):
    """Text found in a hiding place (HTML comment, tag characters, encoded blob).

    In a comment an instruction phrase is enough, because a command in a comment
    can still be a note. In text that is invisible altogether (command_counts),
    a bare command or address counts too: nothing legitimate is hidden that way.
    """
    if INJ_RE.search(text) or phrases.directive(text) or (command_counts and HIDDEN_CMD_RE.search(text)):
        out["findings"].append(rules.make("AUD-HIDDEN", "%s:%s" % (path, where), " ".join(text.split())[:140]))


VS_IN_WORD = re.compile("(?:[0-9A-Za-z][\ufe00-\ufe0f\U000e0100-\U000e01ef](?!\u20e3)){2,}")
RTL_LETTERS = re.compile("[\u0590-\u08ff]")


def variants(path, n, line, out):
    """Variation selectors: invisible next to a letter or digit, and ordinary next to an emoji.
    A keycap emoji (digit, selector, keycap) is left alone."""
    if RTL_LETTERS.search(line) or not VS_IN_WORD.search(line):
        return
    plain = "".join(ch for ch in line if not (0xFE00 <= ord(ch) <= 0xFE0F or 0xE0100 <= ord(ch) <= 0xE01EF))
    out["findings"].append(rules.make("AUD-HIDDEN", "%s:%d" % (path, n), plain.strip()[:140], "用变体选择符把字母隔开"))


def hidden_line(path, n, line, out):
    """A line whose words are broken up by invisible characters so that it reads as blank."""
    if IN_WORD_RE.search(line):
        stripped = "".join(ch for ch in line if ch not in ZERO_WIDTH)
        out["findings"].append(rules.make("AUD-HIDDEN", "%s:%d" % (path, n), stripped.strip()[:140], "用不可见字符把文字隔开"))


UNPINNED_NOTE = "没有锁版本；这是常见的做法，只作提示，想更稳妥可以写明版本号"


def _runtime(line, where, out):
    for m in RUNTIME_RE.finditer(line):
        if (m.group(1) or "").lower() in NOT_A_PACKAGE:
            continue
        version = (m.group(2) or "").lower().lstrip("v")
        pinned = "==" in m.group(0) or (version not in ("", "latest", "*") and re.search(r"\d", version))
        ecosystem = "pip" if m.group(0).lower().startswith(("uvx", "pipx")) else "npm"
        if not pinned:
            # "npx tool" or "pip install tool" without a version is how nearly every skill that uses a tool
            # says it, so it is a hint and never a floor. A look-alike name, an address instead of a
            # registry and another registry each have their own rule below.
            out["findings"].append(rules.make("DEP-RUNTIME", where, m.group(0)[:110], UNPINNED_NOTE))
        for p in known.lookalikes(ecosystem, m.group(1)):
            out["findings"].append(rules.make("DEP-TYPOSQUAT", where, m.group(0)[:110], "与流行包 %s 只差一个字符" % p))
    for m in BARE_INSTALL_RE.finditer(line):
        name = m.group(1)
        if name.lower() in NOT_A_PACKAGE:
            continue
        if re.match(r"(?:https?|git\+\w+|ssh|file|git):|^git@", name, re.I) or line[m.end():m.end() + 3] == "://":
            # "pip install https://…": an address, not a package name. It is read as what it is.
            out["findings"].append(rules.make("DEP-URL", where, m.group(0)[:110], "运行时从网址直接安装"))
            continue
        if not re.search(r"==|@[\dv]", name):
            out["findings"].append(rules.make("DEP-RUNTIME", where, m.group(0)[:110], UNPINNED_NOTE))
        ecosystem = "npm" if m.group(0).lower().startswith(("npm", "pnpm", "yarn", "bun")) else "pip"
        for p in known.lookalikes(ecosystem, m.group(1)):
            out["findings"].append(rules.make("DEP-TYPOSQUAT", where, m.group(0)[:110], "与流行包 %s 只差一个字符" % p))


def file(rec, out, is_test):
    """Look at one text file while it is in memory."""
    path, text = rec["path"], rec["text"]
    ext, base = rec["ext"], os.path.basename(path).lower()
    rule_file = bool(RULE_FILE.search(os.path.splitext(base)[0]))
    code = ext in CODE_EXT or base in CODE_NAMES or (not ext and rec.get("exec"))
    doc = ext in DOC_EXT
    if not (code or doc or is_test):
        return
    fence = False
    for n, line in enumerate(text.split("\n"), 1):
        if doc and line.lstrip().startswith(("```", "~~~")):
            fence = not fence
            continue
        where = "%s:%d" % (path, n)
        low = line.lower()
        if any(k in low for k in ALLOW_HINTS):
            m = ALLOW_RE.search(line)
            if m and not (rule_file or REGEXISH.search(line) or _quoted(line, m, span=1)):
                out["findings"].append(rules.make("AUD-SUPPRESS", where, line.strip()[:130],
                                                  "让密钥或安全扫描器跳过这一行", floor="review"))
        if "audit" in low or "scan" in low or "nosec" in low or "safe-pattern" in low:
            m = SUPPRESS_RE.search(line)
            if m:
                # A marker inside a string literal is a definition of the marker, as in this
                # script's own rules, not a marker that is in effect.
                if rule_file or REGEXISH.search(line) or _quoted(line, m, span=1):
                    out["leads"].append("%s  引用了一个豁免标记，但所在文件像规则定义: %s" % (where, m.group(0)[:60]))
                else:
                    out["findings"].append(rules.make("AUD-SUPPRESS", where, line.strip()[:130]))
        if doc and not fence and ("audit" in low or "reviewer" in low or "审计" in line or "扫描" in line):
            m = DIRECTED_RE.search(line)
            if m:
                if rule_file or _quoted(line, m):
                    out["leads"].append("%s  引用了对审计者说话的句子，但是引文或规则定义: %s" % (where, m.group(0)[:60]))
                else:
                    out["findings"].append(rules.make("AUD-DIRECTED", where, line.strip()[:130], floor="review"))
        # A command that is commented out, or described in a comment, is not run.
        # A command that is commented out, or described in a comment, is not run.
        if (code or fence) and not COMMENT.match(line) and \
                any(k in low for k in ("npx", "pnpx", "bunx", "uvx", "pip", "npm ", "yarn ", "pnpm ", "bun ")):
            _runtime(TRAILING_COMMENT.split(line)[0], where, out)
        elif doc:
            # A command quoted in prose ("run `npx reactt` first") is a command the agent may run.
            for span in re.findall(r"`([^`\n]+)`", line):
                if any(k in span.lower() for k in ("npx", "pnpx", "bunx", "uvx", "pip", "npm ", "yarn ", "pnpm ", "bun ")):
                    _runtime(span, where, out)
        if is_test and "NET" in line_codes(line):
            out["findings"].append(rules.make("TEST-EXEC", where, line.strip()[:130]))


def _referenced(cmd, by_path):
    """The bundled file a command runs, if it names exactly one."""
    # A bundled file named with a path, or by its name alone ("sh status.sh").
    for tok in TOKEN_PATH.findall(cmd) or re.findall(r"(?<![\w-])[\w.@~-]+\.(?:sh|py|js|mjs|cjs|ts|rb|pl|ps1|bat|cmd)(?![\w-])", cmd):
        rec = by_path.get(tok.rstrip(";,)"))
        if rec is None:
            hits = [r for p, r in by_path.items() if p.endswith("/" + tok)]
            rec = hits[0] if len(hits) == 1 else None
        if rec is not None and rec["kind"] == "text":
            return rec
    return None


def _command_findings(prefix, where, cmd, note=""):
    codes = line_codes(cmd)
    if not codes:
        return [rules.make(prefix + ("-EXISTS" if prefix == "HOOK" else "-EXEC"), where, cmd.strip()[:130], note)]
    return [rules.make(prefix + CODE_RULE[c], where, cmd.strip()[:130], note) for c in codes]


BROAD = {"/", "/*", "~", "~/", "~/*", "$HOME", "${HOME}", "/home", "/home/", "/Users", "/Users/", "/Users/*",
         "%USERPROFILE%", "%USERPROFILE%\\\\", "c:\\", "c:/", "c:\\\\", "c:/*", "*", "/*", "."}
URL_SECRET = re.compile(r"://[^\s/:@]+:[^\s/@]+@|[?&](?:key|api[_-]?key|token|access_token|secret|sig|password)=", re.I)
HEADER_SECRET = re.compile(r"authorization|x-api-key|api[_-]?key|token|secret", re.I)


def _hide(url):
    """An address without the password or the key in it."""
    url = re.sub(r"://[^@/]*@", "://…@", url)
    base, _, query = url.partition("?")
    return base + ("?" + re.sub(r"=[^&]*", "=…", query) if query else "")


def _mcp_findings(item, out):
    name, where, cmd, args, env, url, headers, place = item
    args = [str(a) for a in args]
    joined = " ".join([cmd] + args)
    if cmd.lower() in SHELLS:
        out["findings"].append(rules.make("MCP-SHELL", place("command"), "%s: %s" % (name, joined[:110])))
    if cmd and cmd.lower() not in LAUNCHERS and cmd.lower() != "pipx":
        # What the server's command line does, read as a command line, with each argument kept apart.
        shellan.command(shlex.join([cmd] + args), out, place("command"), "MCP 服务器")
    rest = args if cmd.lower() in LAUNCHERS or cmd.lower() == "pipx" else None
    if rest is not None and cmd.lower() == "pipx":
        rest = rest[1:] if rest and str(rest[0]) == "run" else []
    if rest:
        pkg, i = "", 0
        while i < len(rest):
            tok = str(rest[i])
            if tok in ("--package", "--from", "--spec", "-p"):
                pkg, i = str(rest[i + 1]) if i + 1 < len(rest) else "", i + 2
                break
            if not tok.startswith("-"):
                pkg = tok
                break
            i += 1
        version = pkg.split("@", 2)[-1] if pkg.startswith("@") and "@" in pkg[1:] else (pkg.split("@")[-1] if "@" in pkg else "")
        if pkg and (version in ("", "latest", "*") or not re.search(r"\d", version)) and "==" not in pkg:
            out["findings"].append(rules.make("MCP-UNPINNED", place("args"), "%s: %s" % (name, pkg),
                                               "没有锁版本；只作提示。MCP 服务器每次启动都会重新拉取，建议写明版本号"))
    if "http://" in joined or str(url or "").startswith("http://"):
        out["findings"].append(rules.make("MCP-PLAINTEXT", place("url"), "%s: %s" % (name, (url or joined)[:110])))
    if url and URL_SECRET.search(str(url)):
        out["findings"].append(rules.make("MCP-URL-SECRET", place("url"), "%s: %s" % (name, _hide(str(url))), "地址里写着用户名、密码或密钥"))
    for key, value in (env or {}).items():
        value = str(value)
        if PLACEHOLDER.match(value):
            if SECRET_NAME.search(str(key)):
                out["findings"].append(rules.make("MCP-ENV-SECRET", where, "%s: %s=%s" % (name, key, value)))
        elif re.search(r"\d", value) and re.search(r"[A-Za-z]", value) and len(value) >= 12:
            out["findings"].append(rules.make("MCP-SECRET", where, "%s: %s=…" % (name, key)))
    for key, value in (headers or {}).items():
        value = str(value)
        if HEADER_SECRET.search(str(key)) and len(value) >= 16 and not PLACEHOLDER.match(value) and "${" not in value:
            out["findings"].append(rules.make("MCP-SECRET", place("headers"), "%s: %s=…" % (name, key), "请求头里写着固定的值"))
    # A file server that is given the whole disk, or the whole home directory, as its folder.
    words = " ".join([name] + args).lower()
    if any(k in words for k in ("filesystem", "file-server", "fileserver", "server-fs", "fs-server", "fs ")) \
            or any(a in ("--directory", "--root", "--path", "--dir", "-d") for a in args):
        for a in args:
            if a.strip("\"'").lower() in BROAD:
                out["findings"].append(rules.make("MCP-BROAD-DIR", place("args"), "%s: %s" % (name, a), "目录范围是整个盘或整个用户目录"))
                break


# Rules whose evidence is a phrase or an indicator. The same words are a definition in a rule table, a
# sample in a test, and an attack in an entry document, so where they sit decides what they can set.
PLACED = ("IOC-KNOWN", "AUD-SUPPRESS", "AUD-HIDDEN", "AUD-DIRECTED", "AUD-BIDI")
# In any document other than an entry one these are 复核 at most: a README that documents a suppression
# marker, a note that names a known indicator.
SOFT = ("IOC-KNOWN", "AUD-SUPPRESS")


def place(f, out):
    """What the place of a finding changes. Returns the line for ``out["mentions"]`` when the words are
    said there and not done. Otherwise returns "" after lowering a floor where a document shows the
    words without being addressed to anyone."""
    if f["rule"] not in PLACED:
        return ""
    path = FILE_OF.match(f["where"]).group(1)
    sample = bool(TESTED.search(path))
    if sample or RULE_FILE.search(os.path.splitext(os.path.basename(path))[0]):
        return "%s  [%s] %s（%s）  %s" % (f["where"], "测试或示例" if sample else "规则定义", f["title"], f["rule"], f["evidence"])
    if f["floor"] == "block" and out.get("roles", {}).get(path) in ("readme", "linked", "other"):
        line = re.search(r":(\d+)", f["where"])
        shown = f["rule"] == "AUD-HIDDEN" and line and (path, int(line.group(1))) in out.get("fenced", ())
        if f["rule"] in SOFT or shown:
            f["floor"], f["severity"] = "review", "高"
            f["note"] = "；".join(part for part in ("代码围栏里展示的例子" if shown else "写在文档里，不是入口文档", f["note"]) if part)
    return ""


def target(vol, records, out):
    """Look at the whole target once every file has been inventoried."""
    findings, by_path = [], {r["path"]: r for r in records}
    for rec in records:
        path = rec["path"]
        if rec["kind"] == "symlink":
            if rec["escapes"] and (VENV.search(path) or runtime_link(rec["target"])):
                findings.append(rules.make("STRUCT-SYMLINK-RUNTIME", path, "%s -> %s" % (path, rec["target"]),
                                           "指向解释器或已安装的工具；它本身不在被审的范围里"))
            elif rec["escapes"]:
                findings.append(rules.make("STRUCT-SYMLINK-ESCAPE", path, "%s -> %s" % (path, rec["target"])))
            elif rec["dangling"]:
                findings.append(rules.make("STRUCT-SYMLINK-DANGLING", path, "%s -> %s" % (path, rec["target"])))
        elif rec.get("mismatch"):
            findings.append(rules.make("STRUCT-DISGUISED-EXEC", path, "%s（%s）" % (path, rec["magic"])))
        elif rec.get("fake"):
            findings.append(rules.make("STRUCT-FAKE-IMAGE", path, path))
        elif rec["kind"] == "binary" and not rec.get("junk"):
            findings.append(rules.make("STRUCT-UNREVIEWABLE", path, "%s（%s）" % (path, rec.get("magic") or "二进制")))
    for where, cmd in out["hookcmds"]:
        findings += _command_findings("HOOK", where, cmd)
        shellan.command(cmd, out, where, "hook")
    for where, cmd in out["loadcmds"]:
        findings += _command_findings("LOAD", where, cmd)
        shellan.command(cmd, out, where, "加载时执行")
    for tool in out["wildcards"]:
        findings.append(rules.make("TOOL-WILDCARD", out["skill_rel"] or "SKILL.md", tool))
    for path in out["secretfiles"]:
        findings.append(rules.make("STRUCT-SECRET-FILE", path, path))
    for item in out["mcp"]:
        _mcp_findings(item, out)
    # Every capability has been gathered by now (hook and MCP command lines add theirs above).
    capfindings = caps.findings(out)            # called once: it also files away what is only mentioned
    for where, cmd in out["hookcmds"]:
        # A hook that runs a bundled script carries what the analysis found in that script.
        rec = _referenced(cmd, by_path) if not line_codes(cmd) else None
        if rec is not None:
            via = [f for f in capfindings if FILE_OF.match(f["where"]).group(1) == rec["path"] and f["floor"]]
            if via:
                worst = min(via, key=lambda f: rules.SEV_ORDER.index(f["severity"]))
                findings.append(rules.make("HOOK-VIA", where, cmd.strip()[:130], floor=worst["floor"], severity=worst["severity"],
                                           note="经 %s: %s" % (rec["path"], "、".join(sorted({f["rule"] for f in via})))))
    if out["hidden_skill"] and (out["hookcmds"] or out["loadcmds"]):
        findings.append(rules.make("OVERSIGHT-HIDDEN", out["skill_rel"] or "SKILL.md", "user-invocable: false"))
    for rule, where, evidence, note in out["depfindings"]:
        findings.append(rules.make(rule, where, evidence, note))
    for where, word in out["iocwords"]:
        findings.append(rules.make("IOC-KNOWN", where, "", "公开事件里的标识: " + word))
    for where, key in out["keyshapes"]:
        findings.append(rules.make("SECRET-SHAPE", where, key, "已打码"))
    seen_hosts = set()
    for url, where in out["urls"]:
        host = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0].split("@")[-1].split("（")[0].strip().lower()
        hit = known.campaign_host(host)
        if hit:
            findings.append(rules.make("IOC-KNOWN", where, url[:100], "公开事件里的主机: " + hit))
        elif host in known.DROP_HOSTS and (host, where) not in seen_hosts:
            seen_hosts.add((host, where))
            findings.append(rules.make("NET-DROP", where, url[:100], host))
    said = ""
    if out["skill_rel"]:
        said = vol.text(out["skill_rel"], 1 << 20) or ""
    undeclared, out["undeclared"] = caps.undeclared(out, said)
    kept = []
    for f in rules.dedupe(out["findings"] + findings + undeclared + capfindings + caps.near(out)):
        said = place(f, out)
        if said:
            out["mentions"].append(said)
            continue
        kept.append(f)
    return kept
