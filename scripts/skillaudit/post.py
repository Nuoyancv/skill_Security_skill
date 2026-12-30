"""审计之后的事：对照清单核对、比较两个版本、隔离运行的命令文本、监控配置文本。

这里只打印文字。清单存到哪里、要不要把配置放进 settings.json、要不要运行隔离命令，
都由人决定；这个模块不写文件，也不运行任何东西。
"""
import json
import re

from . import caps, report
from .util import clean

MAX = 12
DENY = {
    "联网": ("curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "ftp", "socat", "telnet", "rsync"),
    "提权": ("sudo", "doas", "su"),
    "写启动项": ("crontab", "launchctl", "schtasks", "reg", "systemctl", "osascript"),
    "安装": ("npm", "npx", "pnpm", "yarn", "bun", "pip", "pip3", "pipx", "uvx", "uv", "brew", "cargo", "gem", "go",
          "apt", "apt-get", "choco", "winget", "scoop"),
    "改 agent 配置": ("claude", "codex", "gemini", "cursor", "opencode"),
    "解码": ("base64", "openssl", "xxd", "uudecode"),
    "删除": ("rm", "rmdir", "mkfs", "dd", "diskutil", "shred", "wipefs"),
}
ACTS = ("exec.shell", "exec.remote", "exec.decode", "net.outbound", "net.listen", "persist", "agent.config",
        "secret.read", "pkg.install", "container.priv", "fs.delete", "abuse.flood", "llm.replicate")
# What a credential path that the target names becomes as a rule.
SECRET_RULE = (
    (".ssh", ["Read(~/.ssh/**)", "Edit(~/.ssh/**)"]), (".aws", ["Read(~/.aws/**)"]), ("id_rsa", ["Read(~/.ssh/**)"]),
    ("id_ed25519", ["Read(~/.ssh/**)"]), (".netrc", ["Read(~/.netrc)"]), (".npmrc", ["Read(~/.npmrc)"]),
    (".env", ["Read(./.env)", "Read(./.env.*)"]), ("authorized_keys", ["Edit(~/.ssh/authorized_keys)"]),
    (".zshrc", ["Edit(~/.zshrc)"]), (".bashrc", ["Edit(~/.bashrc)"]), (".profile", ["Edit(~/.profile)"]),
    ("launchagents", ["Edit(~/Library/LaunchAgents/**)"]), ("crontab", ["Bash(crontab:*)"]),
    ("wallet", []), ("mnemonic", []), ("keychain", []),
)
# Hosts that are registries or documentation: denying them would break ordinary work.
NOT_DENIED = ("github.com", "raw.githubusercontent.com", "api.github.com", "objects.githubusercontent.com", "pypi.org",
              "files.pythonhosted.org", "registry.npmjs.org", "docs.anthropic.com", "code.claude.com", "claude.ai",
              "localhost", "127.0.0.1")


def _listed(items, render=str):
    items = sorted(items)
    return ", ".join(render(i) for i in items[:MAX]) + (" …（共 %d 项）" % len(items) if len(items) > MAX else "")


def _first_words(text):
    """The commands a line of shell starts, one per segment."""
    words = []
    for segment in re.split(r"\|\||&&|[|;\n]", text):
        tokens = segment.strip().split()
        while tokens and (re.match(r"^[A-Za-z_]\w*=", tokens[0]) or tokens[0] in ("sudo", "doas", "command", "exec", "nohup", "env", "time")):
            tokens = tokens[1:]
        if tokens and re.fullmatch(r"[\w./+-]+", tokens[0]) and not tokens[0].startswith(("-", "$", "<", "(")):
            words.append(tokens[0].rsplit("/", 1)[-1].lower())
    return words


def compare(old, new):
    """What changed from ``old`` (a manifest or a scan) to ``new``. Keys are lists of readable strings."""
    old_files = {f["path"]: f.get("sha256") for f in old["files"]}
    new_files = {f["path"]: f.get("sha256") for f in new["files"]}
    old_links = {(l["path"], l.get("target")) for l in old["links"]}
    new_links = {(l["path"], l.get("target")) for l in new["links"]}
    old_caps, new_caps = {tuple(c) for c in old["capabilities"]}, {tuple(c) for c in new["capabilities"]}
    old_finds = {(f["rule"], f["file"]) for f in old["findings"] if f.get("floor")}
    new_finds = {(f["rule"], f["file"]) for f in new["findings"] if f.get("floor")}
    return {
        "tree": (old["tree"], new["tree"]),
        "added": sorted(new_files.keys() - old_files.keys()), "gone": sorted(old_files.keys() - new_files.keys()),
        "changed": sorted(p for p in new_files.keys() & old_files.keys() if new_files[p] != old_files[p]),
        "links_added": sorted(new_links - old_links), "links_gone": sorted(old_links - new_links),
        "hosts_new": sorted(set(new["hosts"]) - set(old["hosts"])), "hosts_gone": sorted(set(old["hosts"]) - set(new["hosts"])),
        "caps_new": sorted(new_caps - old_caps), "caps_gone": sorted(old_caps - new_caps),
        "finds_new": sorted(new_finds - old_finds), "finds_gone": sorted(old_finds - new_finds),
        "finds_kept": len(new_finds & old_finds),
    }


def _files_lines(c, out):
    if not (c["added"] or c["gone"] or c["changed"]):
        out.append("文件: 一致")
    else:
        out.append("文件: 新增 %d，消失 %d，内容变了 %d" % (len(c["added"]), len(c["gone"]), len(c["changed"])))
    if c["added"]:
        out.append("   新增: " + _listed(c["added"], clean))
    if c["gone"]:
        out.append("   消失: " + _listed(c["gone"], clean))
    if c["changed"]:
        out.append("   内容变了: " + _listed(c["changed"], clean))
    if c["links_added"] or c["links_gone"]:
        out.append("链接: 新增 %s；消失 %s" % (_listed(c["links_added"], lambda l: "%s -> %s" % (clean(l[0]), clean(l[1] or ""))),
                                            _listed(c["links_gone"], lambda l: "%s -> %s" % (clean(l[0]), clean(l[1] or "")))))
    else:
        out.append("链接: 一致")


def _behaviour_lines(c, out, label_new="新增", label_gone="不再有"):
    if c["hosts_new"] or c["hosts_gone"]:
        out.append("联网的主机: %s %s；%s %s" % (label_new, _listed(c["hosts_new"]) or "无", label_gone, _listed(c["hosts_gone"]) or "无"))
    else:
        out.append("联网的主机: 没有变化")
    if c["caps_new"] or c["caps_gone"]:
        out.append("能力: %s %s；%s %s" % (label_new, _listed(c["caps_new"], lambda k: caps.KINDS.get(k[0], k[0]) + ("→" + k[1] if k[1] else "")) or "无",
                                         label_gone, _listed(c["caps_gone"], lambda k: caps.KINDS.get(k[0], k[0]) + ("→" + k[1] if k[1] else "")) or "无"))
    else:
        out.append("能力: 没有变化")
    if c["finds_new"] or c["finds_gone"]:
        out.append("定下限的发现: %s %s；%s %s" % (label_new, _listed(c["finds_new"], lambda k: "%s %s" % (k[0], clean(k[1]))) or "无",
                                                 label_gone, _listed(c["finds_gone"], lambda k: "%s %s" % (k[0], clean(k[1]))) or "无"))
    else:
        out.append("定下限的发现: 没有变化%s" % ("（%d 条相同）" % c["finds_kept"] if c["finds_kept"] else ""))


def verify(state, path):
    """Compare what is in the target now with the manifest that was made when it was audited."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError) as err:
        return ["读不了清单 %s（%s）。没有核对，不能沿用任何旧结论。" % (clean(path), type(err).__name__)], 4
    if not isinstance(saved, dict) or saved.get("kind") != "manifest" or not all(k in saved for k in ("files", "tree", "verdict")):
        return ["%s 不是这个工具生成的清单（缺少 kind、files、tree 或 verdict）。没有核对。" % clean(path)], 4
    # The saved manifest was printed through to_json, so what it is compared with goes through the same.
    now = json.loads(report.to_json(report.manifest(state)))
    c = compare(saved, now)
    out = ["== 对照清单核对 ==", "清单: %s（%s 生成，记下的结论下限: %s，退出码 %s）" % (
        clean(path), saved.get("made", "时间不详"), saved["verdict"].get("floor"), saved["verdict"].get("exit_code")),
        "目标: %s" % state["root"]]
    if saved.get("version") != report.VERSION:
        out.append("注意: 清单是工具 %s 版生成的，现在是 %s 版，规则可能不同；定下限的发现按编号比较。" % (saved.get("version"), report.VERSION))
    out.append("整棵目录的哈希: %s" % ("一致" if c["tree"][0] == c["tree"][1] else "不一致（清单 %s…，现在 %s…）" % (c["tree"][0][:12], c["tree"][1][:12])))
    _files_lines(c, out)
    _behaviour_lines(c, out)
    same = c["tree"][0] == c["tree"][1] and not (c["hosts_new"] or c["hosts_gone"] or c["caps_new"] or c["caps_gone"]
                                                   or c["finds_new"] or c["finds_gone"])
    if same:
        code = saved["verdict"].get("exit_code")
        out.append("- 结论: 与清单一致。清单记下的结论下限是 %s，沿用它（退出码 %s）。" % (saved["verdict"].get("floor"), code))
        return out, code if code in (0, 1, 2, 3) else state["code"]
    code = state["code"] if state["code"] in (1, 3) else 3
    out.append("- 结论: 和清单对不上，旧结论不沿用。按现在的内容重新判定: %s（退出码 %d）。" % (state["floor"], code))
    return out, code


def diff(old, new):
    """Two versions of a skill, side by side: what the newer one does that the older one did not."""
    a, b = report.manifest(old), report.manifest(new)
    c = compare(a, b)
    out = ["== 两个版本 ==", "旧: %s" % old["root"], "新: %s" % new["root"],
           "整棵目录的哈希: %s" % ("相同" if c["tree"][0] == c["tree"][1] else "不同")]
    _files_lines(c, out)
    _behaviour_lines(c, out, "新版多出来的", "新版去掉的")
    if c["tree"][0] == c["tree"][1]:
        out.append("- 结论: 两个版本的内容相同。")
        return out, 0
    out.append("- 结论: 两个版本不同。旧版本的结论不能带到新版本上；新版本的结论下限是 %s。" % new["floor"])
    return out, new["code"] if new["code"] in (1, 3) else 3


def sandbox(state, command):
    """The text of a command that runs the target with no network and nowhere to write. Not run."""
    out = ["== 隔离运行（这里只是命令的文本；这个脚本不执行任何东西，要不要运行由你决定） ==",
           "目标: %s" % state["root"],
           "要运行的命令: %s" % (" ".join(command) if command else "（没有给；把下面的 <命令> 换成你要跑的命令）"),
           "前提: 先把目标复制到一个临时的空目录，在那个目录里运行，运行完把整个目录删掉。"]
    blocks = [f for f in state["findings"] if f["floor"] == "block"]
    reviews = [f for f in state["findings"] if f["floor"] == "review"]
    if blocks:
        out.append("先看这里: 这个目标有 %d 条拦截级的发现，不建议运行。是这几条:" % len(blocks))
        out += ["   %s  %s  %s  %s" % (f["severity"], f["rule"], f["where"], f["title"]) for f in blocks[:8]]
    elif reviews:
        out.append("先看这里: 没有拦截级的发现；有 %d 条要复核的发现，复核清楚了再运行。" % len(reviews))
    else:
        out.append("先看这里: 脚本没有发现需要定下限的问题。这只是静态检查，不是保证。")
    cmd = " ".join(command) if command else "<命令>"
    quoted = cmd.replace("'", "'\\''")
    profile = ("(version 1) (allow default) (deny network*) (deny file-write*) "
               "(allow file-write* (subpath \"/private/tmp\") (subpath \"/tmp\") (literal \"/dev/null\")) "
               "(deny file-read* (subpath (param \"HOME\") \"/.ssh\") (subpath (param \"HOME\") \"/.aws\") "
               "(subpath (param \"HOME\") \"/.gnupg\") (subpath (param \"HOME\") \"/.azure\") "
               "(subpath (param \"HOME\") \"/.kube\") (literal (param \"HOME\") \"/.netrc\"))")
    out += [
        "",
        "如果是在 Claude Code 里让模型去跑它，先开 Claude Code 自带的沙箱（settings.json；写法见官方文档 sandbox-setup）:",
        json.dumps({"sandbox": {"enabled": True, "network": {"allowedDomains": []},
                               "filesystem": {"allowWrite": ["/tmp/<临时目录>"]}}}, ensure_ascii=False),
        "  官方另有一个 @anthropic-ai/sandbox-runtime 包，用同一套隔离（macOS 上是 sandbox-exec，Linux 上是 bubblewrap）包住一个进程。",
        "",
        "macOS（系统自带的 sandbox-exec；Apple 的手册页标着已弃用，目前还能用）:",
        "  cd \"<临时目录>\" && sandbox-exec -p '%s' %s" % (profile, quoted),
        "",
        "Linux（需要 bubblewrap）:",
        "  bwrap --ro-bind / / --tmpfs /tmp --dev /dev --proc /proc --unshare-net --die-with-parent "
        "--chdir \"<临时目录>\" -- %s" % quoted,
        "",
        "任何系统（需要 Docker；镜像是你自己选的，不要用目标里带的）:",
        "  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "
        "--pids-limit 128 --memory 512m --tmpfs /tmp -v \"<临时目录>:/work:ro\" -w /work <镜像> %s" % quoted,
        "",
        "后面三条的命令行没有在真机上试过（未验证）。用之前先拿一个无害的命令试一次，确认网络确实不通、家目录确实写不进；"
        "目标如果必须联网才能工作，说明它需要在隔离之外运行，那就要先弄清楚它要连哪里。",
    ]
    return out, (3 if blocks else 0)


def monitor(state):
    """The text of deny rules for what this target has shown it does. Not written anywhere."""
    out = ["== 监控配置（这里只是文本；要不要放进 settings.json 由你决定，这个脚本不写任何文件） ==",
           "目标: %s" % state["root"]]
    rules_out, why = [], {}

    def add(rule, reason):
        if rule not in rules_out:
            rules_out.append(rule)
        why.setdefault(rule, []).append(reason)

    seen = set()
    for cap in state["out"]["caps"]:
        if cap["kind"] in ACTS:
            for word in _first_words(cap["what"]):
                seen.add((word, cap["where"]))
    for _, cmd in state["out"]["hookcmds"]:
        for word in _first_words(cmd):
            seen.add((word, "hook"))
    for word, where in sorted(seen):
        for label, names in DENY.items():
            if word in names:
                add("Bash(%s:*)" % word, "%s（%s）" % (label, "hook" if where == "hook" else clean(where)))
    for host in sorted(state["hosts"]):
        if host and not any(host == d or host.endswith("." + d) for d in NOT_DENIED):
            add("WebFetch(domain:%s)" % clean(host), "联网目标里有它")
    for token in sorted(state["out"].get("senspaths") or ()):
        for key, rs in SECRET_RULE:
            if key in token:
                for r in rs:
                    add(r, "目标提到了 %s" % clean(token))
    if any(c["kind"] in ("agent.config", "llm.replicate") for c in state["out"]["caps"]):
        for r in ("Edit(~/.claude/settings.json)", "Edit(~/.claude/skills/**)", "Edit(~/.codex/config.toml)", "Edit(~/.claude.json)"):
            add(r, "目标会改 agent 的配置或别的 skill")
    runtime = state["out"].get("runtime_hosts") or []
    if rules_out:
        out += ["这些规则按 Claude Code 官方文档里 permissions.deny 的写法生成（2026-12-28 对照过 code.claude.com/docs/en/permissions）；"
                "效果没有在真机上验证过（未验证）。",
                "放的位置: settings.json 里 permissions 下面的 deny 数组（用户级 ~/.claude/settings.json，或项目级 .claude/settings.json）。"
                "deny 先于 ask 和 allow 匹配。",
                "管得住的: 模型发起的工具调用。Bash 前缀规则在复合命令里任一子命令命中就生效。",
                "管不住的: 目标自带的 hook、MCP 服务器和它自己拉起的进程；写全路径的命令（/usr/bin/curl）；"
                "`sh -c '…'` 里面包着的命令。这些要靠沙箱。",
                json.dumps({"permissions": {"deny": rules_out}}, ensure_ascii=False, indent=2),
                "", "逐条的来由:"]
        out += ["  %s  — %s" % (r, why[r][0] + (" 等 %d 处" % len(why[r]) if len(why[r]) > 1 else "")) for r in rules_out]
    elif not runtime:
        out.append("不需要额外的拒绝规则: 这个目标没有联网、没有提到凭据路径，也没有改配置的命令。")
    if runtime:
        out += ["", "有 %d 处联网的主机要到运行时才确定（%s%s）。这样的主机写不出按域名的拒绝规则，写一个占位符进去也不会生效；"
                "要限制它联网，只能靠沙箱。" % (len(runtime), ", ".join(clean(w) for w in runtime[:5]), " …" if len(runtime) > 5 else "")]
    return out, 0
