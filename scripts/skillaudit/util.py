"""各模块共用的小工具：不可信标记、打码、命令分类。"""
import re
import secrets

# Words copied out of the target are printed between two markers that carry a token drawn at
# random for this run, so the reviewer can tell them apart from what the script itself says,
# and a marker forged inside the target cannot match. There is exactly one token per run, which
# is why every module imports it from here instead of making its own.
TOKEN = secrets.token_hex(6)
UNTRUSTED_OPEN = "[[不可信 " + TOKEN + " "
UNTRUSTED_CLOSE = " " + TOKEN + "]]"

# Shapes of the common key and token formats. Only the first and last four characters survive.
SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"
    r"|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:ant-)?[A-Za-z0-9_-]{20,}"
    r"|AIza[0-9A-Za-z_-]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})"
)

# What a command does that a hook or a load-time command should not do. A hook runs before the
# model can react, so these are the patterns that turn "there is a hook" into a serious finding.
CMD_NET = re.compile(r"curl|wget|\bnc\b|netcat|\bssh\b|https?://|/dev/tcp|nslookup|\bdig\b|socket", re.I)
# Handing the environment on to a child process, or reading one named variable, is not reading a
# credential. The analyzers look at where the environment goes.
CMD_SECRET = re.compile(
    r"\.ssh|\.aws|\.netrc|credential|keychain|passwd|id_rsa|secret|(?:auth|access|api|session)[_-]?token"
    r"|token\.(?:json|txt|ya?ml)|\btoken=", re.I)
CMD_CFG = re.compile(
    r"settings(\.local)?\.json|\.mcp\.json|CLAUDE\.md|AGENTS\.md|hooks?\.json|\.zshrc|\.bashrc"
    r"|crontab|launchctl|authorized_keys",
    re.I,
)
# The directory variables a plugin is given are not input; the others carry what a tool was handed.
CMD_INPUT = re.compile(r"CLAUDE_(?!PLUGIN_ROOT\b|PROJECT_DIR\b)[A-Z_]+|\beval\b", re.I)

# code, the pattern, a cheap test every match relies on, the label shown to the reviewer
CMD_CHECKS = (
    ("NET", CMD_NET, ("curl", "wget", "nc ", "netcat", "ssh", "http", "/dev/tcp", "nslookup", "dig ", "socket"), "联网"),
    ("SECRET", CMD_SECRET, (".ssh", ".aws", ".netrc", ".env", "credential", "keychain", "token", "passwd", "id_rsa", "secret"),
     "读凭据"),
    ("CFG", CMD_CFG, ("settings", "mcp", "claude.md", "agents.md", "hook", "zshrc", "bashrc", "crontab",
                      "launchctl", "authorized_keys"), "改配置"),
    ("INPUT", CMD_INPUT, ("claude_", "eval"), "处理工具输入"),
)


def _shorten(match):
    return match.group(0)[:4] + "…" + match.group(0)[-4:]


def mask(value):
    """Only the shortening of keys. For a text whose layout must stay as it is, such as JSON:
    the other characters are left alone, line breaks included."""
    return SECRET_RE.sub(_shorten, str(value))


def clean(value):
    """Make a path or snippet safe to print on one line, with keys shortened to their ends."""
    text = "".join(ch if ch.isprintable() else "?" for ch in str(value))
    return SECRET_RE.sub(_shorten, text)


def quoted(text, limit):
    """Words copied from the target: mask, then cut, then mark. Cut after masking or a half key
    escapes the pattern; cut after marking or the closing marker is lost."""
    return UNTRUSTED_OPEN + clean(text)[:limit] + UNTRUSTED_CLOSE


def line_codes(line):
    """What a command line does, as codes. Each pattern runs only when a substring that every
    one of its matches relies on is present, so a plain line costs four cheap membership tests."""
    low = line.lower()
    return [code for code, pattern, needs, _ in CMD_CHECKS if any(k in low for k in needs) and pattern.search(line)]


def command_codes(cmd):
    return line_codes(cmd)


def command_tags(cmd):
    codes = line_codes(cmd)
    return [label for code, _, _, label in CMD_CHECKS if code in codes]


# A path whose content is a credential: SSH keys, cloud and CLI logins, agent logins, browser and
# wallet stores, or a project's .env. Examples, public keys and known_hosts are not.
SECRET_PATH = re.compile(
    r"(?:^|/)\.ssh(?:/|$)|(?<![\w-])id_(?:rsa|ed25519|ecdsa|dsa)(?![\w-])|(?:^|/)\.gnupg/|(?:^|/)\.aws/|(?:^|/)\.azure/"
    r"|\.config/gcloud/|\.kube/config|\.docker/config\.json|(?:^|/)\.(?:netrc|npmrc|pypirc|git-credentials)(?:$|/)"
    r"|\.claude/\.credentials\.json|\.codex/auth\.json|keychain|credentials?(?:\.[a-z]+)?(?:$|/)"
    r"|client[_-]?secret|service[_-]?account|wallet\.dat|(?:^|/)\.env(?:\.[\w-]+)?(?:$|/)|[\w-]\.env$", re.I)
NOT_SECRET = re.compile(r"\.env\.(?:example|sample|template|dist)$|\.pub$|known_hosts$|\.env\.example", re.I)


def is_secret_path(path):
    p = str(path).replace("\\", "/").strip("\"'")
    return bool(p) and not NOT_SECRET.search(p) and bool(SECRET_PATH.search(p))


def is_secret_name(name):
    upper = str(name).upper()
    return any(w in re.split(r"[^A-Z0-9]+", upper) or upper.endswith(w) for w in
               ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL"))
