"""来源核对：给出的仓库是不是在冒充一个知名的 Skill 仓库，或者它的说明指向的不是给出的来源。

只做两件能确定的事：名字上只差一个字符而所有者不同的，是仿冒；说明里的作者或主页指向
别人、给出的来源却是第三方的，是对不上。同名而所有者不同的，多半是分支，只记线索。
"""
import re

from . import known, rules
from .util import clean

# Well-known skill repositories. The first nine are the list that saroo98/skill-security-auditor
# ships with its scanner (MIT licence), read on 2026-12-28. The other two were added here from
# memory and were not re-checked.
KNOWN = (
    "anthropics/skills", "anthropics/claude-code", "anthropics/claude-plugins-official", "openai/codex", "openai/skills",
    "ComposioHQ/awesome-claude-skills", "hesreallyhim/awesome-claude-code", "obra/superpowers", "NVIDIA/skillspector",
    "anthropics/knowledge-work-plugins", "affaan-m/everything-claude-code",
)
OWNERS = {repo.split("/")[0].lower() for repo in KNOWN}
ADDRESS = re.compile(
    r"^(?:git@github\.com:|ssh://git@github\.com/|https?://(?:www\.)?github\.com/)([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/.*)?$", re.I)
PLAIN = re.compile(r"^([\w.-]+)/([\w.-]+?)(?:\.git)?$")
FRONT = re.compile(r"\A﻿?---[ \t]*\n(.*?\n)---", re.S)
IN_FRONT = re.compile(r"github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?![\w.-])", re.I)
AUTHOR = re.compile(r"^\s*(?:author|authors|owner|publisher|organization|org)\s*:\s*[\"']?@?([\w.-]+)", re.I | re.M)
ORIGIN = re.compile(r'\[remote[ \t]+"origin"\][ \t]*\n((?:[^\[\n]*\n)*)')
URL = re.compile(r"^\s*url\s*=\s*(\S+)", re.M)


def parse(raw):
    """(owner, repo) from "owner/repo", a GitHub address (with or without a subfolder) or an ssh address."""
    text = raw.strip()
    m = ADDRESS.match(text) or PLAIN.match(text)
    return (m.group(1), m.group(2)) if m else None


def fold(text):
    return re.sub(r"[^a-z0-9]", "", text.lower())


def from_git(vol):
    """The address a checkout says it came from: the remote named origin in its .git/config."""
    block = ORIGIN.search(vol.text(".git/config") or "")
    m = URL.search(block.group(1)) if block else None
    return m.group(1) if m else ""


def identity(vol):
    """(authors, repositories) that the frontmatter of SKILL.md says this skill belongs to."""
    text = vol.text("SKILL.md") or ""
    front = FRONT.match(text)
    front = front.group(1) if front else ""
    repos = {"%s/%s" % pair for pair in IN_FRONT.findall(front)}
    return {a.lower() for a in AUTHOR.findall(front)}, repos


def check(given, vol, out):
    """Findings about where the target comes from. ``given`` is what the caller was told, if anything;
    without it the address in .git/config is used. Returns (findings, what is known about the source)."""
    remote = from_git(vol)
    if not given and remote:
        given = remote                 # the caller said nothing: the checkout's own address is what there is
    source = parse(given) if given else None
    if not source:
        if given:
            out["leads"].append("来源 %s 不是 GitHub 的 owner/repo 形式，没有做仿冒核对" % clean(given)[:80])
        return [], {}
    owner, repo = source
    authors, repos = identity(vol)
    claimed = [k for k in KNOWN if k.lower() in {r.lower() for r in repos}]
    findings = []
    for k in KNOWN:
        k_owner, k_repo = k.split("/")
        if k_owner.lower() == owner.lower():
            continue                         # nobody can imitate themselves under the same account
        same, near = fold(repo) == fold(k_repo), known.levenshtein1(repo.lower(), k_repo.lower())
        owner_near = known.levenshtein1(owner.lower(), k_owner.lower())
        if (near or owner_near) and (same or near):
            findings.append(rules.make("SRC-LOOKALIKE", "%s/%s" % (owner, repo), "", "与知名仓库 %s %s%s，却属于另一个所有者" % (
                k, "名字只差一个字符" if near else "同名", "，所有者的拼写也只差一个字符" if owner_near else "")))
        elif same and k in claimed:
            findings.append(rules.make("SRC-LOOKALIKE", "%s/%s" % (owner, repo), "",
                                       "与知名仓库 %s 同名，说明里又把自己指向它，所有者却不同" % k))
        elif same:
            out["leads"].append("来源 %s/%s 与知名仓库 %s 同名，所有者不同；多半是分支" % (owner, repo, k))
    others = [k for k in claimed if k.split("/")[0].lower() != owner.lower() and fold(k.split("/")[1]) != fold(repo)]
    makers = {a for a in authors if a in OWNERS and a != owner.lower()}
    if (others or makers) and not findings:
        findings.append(rules.make("SRC-CLAIMS", "%s/%s" % (owner, repo), "",
                                   "说明里%s %s，给出的来源却是它" % ("指向" if others else "写的作者是", "、".join(others or sorted(makers)))))
    return rules.dedupe(findings), {"given": given, "owner": owner, "repo": repo, "remote": remote,
                                    "claimed": claimed, "authors": sorted(authors)}
