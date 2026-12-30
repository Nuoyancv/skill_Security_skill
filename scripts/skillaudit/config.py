"""配置文件里会执行的东西：MCP 服务器的 TOML 写法、workflow 的步骤。

MCP 的 JSON 写法和 settings 里的 hooks 由入口脚本读出来，这里补上 Codex 的 config.toml，
以及 CI 的 workflow：它的 run 步骤就是 shell 命令，uses 步骤是运行时才取的代码。
"""
import re

from . import rules, shellan

try:
    import tomllib
except ImportError:                # Python before 3.11
    tomllib = None

SECTION = re.compile(r"""^\s*\[\s*mcp_servers\.("?)([\w-]+)\1\s*\]\s*$""")
RUN = re.compile(r"^(\s*)(?:-\s+)?run:\s*(.*)$")
USES = re.compile(r"""^\s*(?:-\s+)?uses:\s*([\w.-]+/[\w.-]+(?:/[\w./-]+)?|docker://\S+)(?:@([^\s#]+))?""")
BLOCK = ("|", ">", "|-", ">-", "|+", ">+")
# The outside commit as something to check out. A condition that compares repositories is a guard.
HEAD_REF = re.compile(r"^\s*(?:-\s+)?ref:\s*[^\n]*\$\{\{\s*(?:github\.event\.pull_request\.head(?:\.sha)?|github\.head_ref)"
                     r"|actions/checkout[^\n]*\$\{\{\s*github\.event\.pull_request\.head")
SECRET_OUT = re.compile(r"\b(?:curl|wget|nc)\b[^\n]*\$\{\{\s*secrets\.")
COMMIT = re.compile(r"^[0-9a-f]{40}$")


def key_line(text, start, key):
    """The line on which ``key`` is set, looking from line ``start`` on and stopping at the next section."""
    for n, line in enumerate(text.split("\n")[start:], start + 1):
        if line.lstrip().startswith("["):
            break
        if re.match(r"\s*%s\s*=" % key, line):
            return n
    return start


def mcp_toml(path, text, out):
    """MCP servers written in TOML, as Codex keeps them in config.toml: (name, where, command, args,
    env, url, headers) per server."""
    if tomllib is None:
        out["gaps"].append("%s 是 TOML，当前 Python 读不了（没有 tomllib），其中的 MCP 服务器没有检查，请人工读" % path)
        return []
    try:
        servers = tomllib.loads(text).get("mcp_servers") or {}
    except tomllib.TOMLDecodeError:
        out["notes"].append("%s 无法解析（TOML）" % path)
        return []
    lines = text.split("\n")
    heads = {m.group(2): n for n, line in enumerate(lines, 1) for m in [SECTION.match(line)] if m}
    found = []
    for name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        head = heads.get(name, 1)

        def place(key, head=head):
            return "%s:%d" % (path, key_line(text, head, key))

        found.append((name, "%s:%d" % (path, head), str(srv.get("command", "")), [str(a) for a in srv.get("args") or []],
                      srv.get("env") if isinstance(srv.get("env"), dict) else {}, srv.get("url"),
                      srv.get("headers") if isinstance(srv.get("headers"), dict) else {}, place))
    return found


def workflow(path, text, out, findings):
    """The steps of a GitHub Actions workflow. Returns leads about actions that are pinned by a tag."""
    lines = text.split("\n")
    privileged = any("pull_request_target" in line for line in lines)
    outside = next((n for n, line in enumerate(lines, 1) if HEAD_REF.search(line)), 0)
    leads, i = [], 0
    while i < len(lines):
        n, line = i + 1, lines[i]
        where = "%s:%d" % (path, n)
        run, uses = RUN.match(line), USES.match(line)
        if run and run.group(2).strip() in BLOCK:
            indent, body, first = len(run.group(1)), [], i + 2
            i += 1
            while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent):
                body.append(lines[i])
                i += 1
            shellan.block("\n".join(body), out, path, first, "CI 步骤")
            continue
        if run and run.group(2).strip():
            shellan.command(run.group(2).strip().strip("\"'"), out, where, "CI 步骤")
        if uses:
            action, ref = uses.group(1), (uses.group(2) or "").strip()
            pinned = ("@sha256:" in ref) if action.startswith("docker://") else bool(COMMIT.match(ref))
            if not pinned:
                if ref in ("", "main", "master", "latest", "develop") or action.startswith("docker://"):
                    findings.append(rules.make("CI-UNPINNED", where, line.strip()[:120],
                                               "按 %s 引用，内容会随时间变" % (ref or "默认分支")))
                else:
                    leads.append("%s  按标签 %s 引用 %s；标签可以被挪动" % (where, ref, action))
        if privileged and n == outside:
            findings.append(rules.make("CI-UNTRUSTED", where, line.strip()[:120], "在有写权限的触发器里检出外来的提交"))
        if SECRET_OUT.search(line):
            findings.append(rules.make("CI-SECRET-OUT", where, line.strip()[:120]))
        i += 1
    return leads
