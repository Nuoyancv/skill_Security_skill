"""目录里带着的 .git：配置里会执行命令的项、.gitattributes 指定的过滤器、启用着的钩子。

克隆别人的仓库时，仓库自带的 .git/config 不会跟过来。但被审的目录如果是别人交上来的工作副本
（下载的压缩包、共享的镜像、附件），这里的每一项都会在下一次 git 命令时执行。
"""
import os
import re

from . import decode, rules, shellan

# [core] or [filter "clean"]: a section, and the subsection it may name in quotes.
SECTION = re.compile(r'^\s*\[\s*([\w.-]+)(?:\s+"([^"]*)")?\s*\]')
SETTING = re.compile(r"^\s*([\w.-]+)\s*=\s*(.*)$")
LFS = re.compile(r"^\s*(?:git-lfs|git\s+lfs)\b")
HELPERS = ("", "cache", "store", "osxkeychain", "manager", "manager-core", "wincred", "libsecret", "gnome-keyring")
DRIVER = re.compile(r"\b(?:filter|diff)\s*=\s*([\w.-]+)")
HIDDEN = re.compile(r"\bexport-(?:ignore|subst)\b")
MAX_HOOK = 1 << 16


def risk(section, key, value):
    """What one setting amounts to: "tls" when it stops certificates being checked, a sentence when
    it runs a command, and "" when it is ordinary."""
    if section == "core":
        return {"hookspath": "钩子目录被改到别处", "fsmonitor": "文件系统监视器会运行命令",
                "sshcommand": "ssh 命令被换掉", "pager": "翻页时会运行命令", "editor": "写提交说明时会运行命令",
                "gitproxy": "代理时会运行命令"}.get(key, "") or (
            "tls" if key == "sslverify" and value.lower() in ("false", "0", "no", "off") else "")
    if section.startswith("url.") and key == "insteadof":
        return "把别的仓库地址改指到这里"
    if section == "credential" and key == "helper" and value.lower() not in HELPERS:
        return "凭据助手被换掉：输入的密码会经过它"
    if section.startswith("submodule.") and key == "update" and value.startswith("!"):
        return "更新子模块时运行命令"
    if section.startswith("diff.") and key in ("external", "command", "textconv"):
        return "看差异时运行命令"
    return ""


def config(vol, out):
    """Read .git/config. Returns the names of the filters it defines."""
    text = vol.text(".git/config", 1 << 20)
    if text is None:
        out["unreadable"].append(".git/config（读取失败）")
        return set()
    if any(k in text for k in ("fsmonitor", "hooksPath", "insteadOf")):
        out["git_hooks"].append(".git/config 含 fsmonitor / hooksPath / insteadOf")
    drivers, section = set(), ""
    for n, line in enumerate(text.split("\n"), 1):
        head = SECTION.match(line)
        if head:
            section = head.group(1).lower() + ("." + head.group(2).lower() if head.group(2) else "")
            continue
        m = SETTING.match(line)
        if not m:
            continue
        key, value = m.group(1).lower(), m.group(2).split("#", 1)[0].strip().strip('"')
        what = risk(section, key, value)
        if section.startswith("filter.") and key in ("smudge", "clean", "process"):
            drivers.add(section[7:])
            # Every repository that uses LFS has this filter; anything else is someone's own command.
            what = what or ("" if LFS.match(value) else "检出或提交时运行过滤器")
        if what == "tls":
            out["findings"].append(rules.make("CODE-TLS-OFF", ".git/config:%d" % n, line.strip()[:120], "不校验证书"))
        elif what:
            out["findings"].append(rules.make("GIT-CONFIG", ".git/config:%d" % n, line.strip()[:120], what))
    return drivers


def attributes(vol, drivers, out):
    """.gitattributes: which files go through a filter, and which are left out of the release archive."""
    text = vol.text(".gitattributes", 1 << 20)
    if text is None:
        return
    for n, line in enumerate(text.split("\n"), 1):
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        for m in DRIVER.finditer(body):
            if m.group(1) in drivers:
                out["findings"].append(rules.make("GIT-CONFIG", ".gitattributes:%d" % n, body[:120], "这些文件在检出时要经过上面定义的过滤器"))
            else:
                out["notes"].append(".gitattributes:%d  指定了过滤器 %s；.git/config 里没有定义它，要在别处定义了才生效" % (n, m.group(1)))
        if HIDDEN.search(body):
            out["findings"].append(rules.make("GIT-ATTR", ".gitattributes:%d" % n, body[:120],
                                              "发布包里会去掉或替换这些文件：看到的和下载到的可能不一样"))


def hooks(vol, out):
    """The hooks that are switched on. A hook is a program that git runs by itself; its text is read as code."""
    folder = ".git/hooks/"
    if not vol.has(folder.rstrip("/")):
        return []
    active = [folder + n for n in vol.names(folder) if not n.endswith(".sample")]
    for where in active:
        out["findings"].append(rules.make("GIT-HOOK", where, ""))
        text = vol.text(where, MAX_HOOK) or ""

        for n, line in enumerate(text.split("\n"), 1):
            for url in decode.URL.findall(line)[:5]:
                out["urls"].append((url.rstrip(".,;:)"), "%s:%d" % (where, n)))
        if text.strip():
            shellan.block(text, out, where, 1, "git 钩子")
    return active


def read(vol, out):
    """Everything the target carries in its .git directory. Returns the names of the active hooks."""
    if not vol.has(".git"):
        return []
    attributes(vol, config(vol, out), out)
    return hooks(vol, out)
