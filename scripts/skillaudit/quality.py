"""质量、体积与兼容性。

给维护者和评审者参考用：名字和说明是否规范、引用的文件在不在、体积有多大、有没有把某个人的
路径或某个系统才有的命令写死。不影响安全结论，退出码也不看这里。

参考分（--score）把安全发现和这些问题加在一起折成 0 到 100。它会让很多小问题把分数拉低，
也会让一个严重问题被平均掉，所以只能参考；结论以上面的“结论下限”为准。
"""
import os
import posixpath
import re

NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
LINK = re.compile(r"\]\(([^)\s]+)\)")
TICKED = re.compile(r"`([\w.@-]+/[\w./@-]+\.[A-Za-z0-9]{1,6})`")
AT_REF = re.compile(r"^\s*@([\w./-]+\.[A-Za-z0-9]{1,6})\b", re.M)
USER_PATH = re.compile(r"/Users/(?!Public|Shared/)[A-Za-z0-9._-]+/|/home/(?!linuxbrew/)[A-Za-z0-9._-]+/|"
                       r"[A-Za-z]:\\Users\\(?!Public|Default)[^\\\s\x22\x27]+\\")
PORTABLE = re.compile(r"command -v|uname|sys\.platform|platform\.system|shutil\.which|\bwhich\b")
CODE_EXT = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".rb", ".ps1", ".bat", ".cmd"}
# Commands that exist on one kind of system only.
ONE_SYSTEM = {
    "macOS": {"brew", "pbcopy", "pbpaste", "osascript", "defaults", "mas", "say"},
    "Linux": {"apt", "apt-get", "dnf", "yum", "pacman", "xclip", "xsel", "xdg-open", "apk"},
    "Windows": {"choco", "winget", "scoop", "reg", "schtasks"},
}
TOKEN_LIMIT, TOKEN_LONG, SIZE_LIMIT, SCRIPT_LIMIT = 5000, 10000, 200 << 10, 20
GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (50, "E"), (0, "F"))


def tokens(text):
    """A rough count: a Chinese, Japanese or Korean character is one to two tokens, four other characters one."""
    wide = sum(1 for ch in text if "぀" <= ch <= "鿿" or "가" <= ch <= "힯" or "豈" <= ch <= "﫿")
    return int(wide * 1.3 + (len(text) - wide) / 4)


def _words(command):
    """The commands a line of code starts, one per segment."""
    words = []
    for segment in re.split(r"\|\||&&|[|;\n]", command):
        tok = segment.replace("[", " ").replace("]", " ").replace(",", " ").replace('"', " ").strip().split()
        while tok and (re.match(r"^[A-Za-z_]\w*=", tok[0]) or tok[0] in ("sudo", "doas", "env", "command", "exec", "nohup")):
            tok = tok[1:]
        if tok and re.fullmatch(r"[\w./+-]+", tok[0]):
            words.append(tok[0].rsplit("/", 1)[-1].lower())
    return words


def missing_references(vol, records):
    """Files that a SKILL.md points at that are not in the skill."""
    paths = {r["path"] for r in records}
    lines = []
    for rec in records:
        if os.path.basename(rec["path"]).lower() != "skill.md" or rec.get("skipped"):
            continue
        text, folder, found = vol.text(rec["path"]) or "", posixpath.dirname(rec["path"]), {}
        folders = {p.split("/", 1)[0] for p in paths if "/" in p}
        for n, line in enumerate(text.split("\n"), 1):
            refs = [r for r in LINK.findall(line) if not r.startswith(("http://", "https://", "mailto:", "#"))]
            refs += [m.group(1) for m in [AT_REF.match(line)] if m]
            # A path in backticks is often an example from somewhere else (a file of the project being
            # worked on). It counts as a reference only when the folder it is in is part of the skill.
            refs += [r for r in TICKED.findall(line) if r.split("/", 1)[0] in folders]
            for ref in refs:
                ref = ref.split("#", 1)[0].strip()
                # A name with a variable or a placeholder in it is not a file that can be looked for.
                if not ref or any(c in ref for c in "$<{*…") or ref in found:
                    continue
                target = posixpath.normpath(posixpath.join(folder, ref))
                if target not in paths and not any(p.startswith(target.rstrip("/") + "/") for p in paths):
                    found[ref] = "%s:%d" % (rec["path"], n)
        lines += ["引用的文件不存在: %s（%s）" % (ref, where) for ref, where in sorted(found.items())]
    return lines[:8]


# A line that takes the home directory from the system rather than spelling somebody's out.
FROM_SYSTEM = re.compile(r"\$\{?HOME\}?|environ\w*[.\[][^\n]*HOME|getenv\([^)]*HOME|USERPROFILE|expanduser")


def written_in(vol, records, out):
    """(home directories spelled out in the files, commands of one system only), each with its place."""
    homes, systems = [], []
    for rec in records:
        if rec["kind"] != "text" or rec.get("skipped"):
            continue
        text = vol.text(rec["path"]) or ""
        code = rec["ext"] in CODE_EXT
        for n, line in enumerate(text.split("\n"), 1):
            m = USER_PATH.search(line)
            if m and (code or rec["ext"] in (".json", ".yaml", ".yml", ".toml")) and not FROM_SYSTEM.search(line):
                homes.append("%s（%s:%d）" % (m.group(0), rec["path"], n))
        # What the analysis read out of the code: a program's command line, as the shell would see it.
        if code and not PORTABLE.search(text):
            for cap in out["caps"]:
                if cap["where"].startswith(rec["path"] + ":"):
                    for word in _words(cap["what"]):
                        system = next((s for s, names in ONE_SYSTEM.items() if word in names), "")
                        if system:
                            systems.append("%s 只在 %s 上有（%s）" % (word, system, cap["where"]))
    return homes[:5], systems[:5]


def check(vol, records, findings, facts, skill_rel, out):
    """What is worth knowing about quality, size and compatibility, and the reference score."""
    notes = []

    def note(points, line):
        notes.append((points, line))

    text_records = [r for r in records if r["kind"] == "text" and not r.get("skipped")]
    size = sum(r["size"] for r in text_records)
    skill_text = (vol.text(skill_rel) or "") if skill_rel else ""
    loaded, total = tokens(skill_text), sum(tokens(vol.text(r["path"]) or "") for r in text_records)
    scripts = sum(1 for r in records if r["ext"] in CODE_EXT)
    measures = "token 估算: SKILL.md 约 %d（每次调用都会加载），全部文本约 %d；文本共 %d KB，脚本 %d 个" % (
        loaded, total, size >> 10, scripts)

    # ---- the name and the description that decide whether the skill is picked
    if not skill_rel:
        notes.append((0, "没有 SKILL.md: 名字、说明和体积无从检查（插件可以只有清单、hook 和 MCP）"))
    else:
        name, label = facts.get("name") or "", vol.label()
        if not name:
            note(10, "没有声明 name")
        elif not NAME.match(name) or len(name) > 64:
            note(5, "name 不合规则（%s）: 应为小写字母、数字和连字符，不超过 64 个字符" % name)
        elif name != label.lower():
            note(3, "name（%s）与目录名（%s）不一致" % (name, label))
        desc = facts.get("description") or ""
        if len(desc) < 20:
            note(8, "description 偏短（%d 字符）: 说不清用途，模型就挑不中它" % len(desc))
        elif len(desc) > 1024:
            note(3, "description 偏长（%d 字符）: 建议 20 到 1024" % len(desc))
        if loaded > TOKEN_LONG:
            note(10, "SKILL.md 过长（约 %d token）: 每次调用都会整个加载，细枝末节应放到按需读取的文件里" % loaded)
        elif loaded > TOKEN_LIMIT:
            note(5, "SKILL.md 偏长（约 %d token）" % loaded)
    bases = [os.path.basename(r["path"]).lower() for r in records]
    if not any(b.startswith(("readme", "license", "licence", "copying")) for b in bases):
        note(3, "缺 README 和 LICENSE: 来源、用途和许可无从查起")
    else:
        if not any(b.startswith("readme") for b in bases):
            note(2, "缺 README")
        if not any(b.startswith(("license", "licence", "copying")) for b in bases):
            note(2, "缺 LICENSE")
    for line in missing_references(vol, records):
        note(4, line)
    if size > SIZE_LIMIT:
        note(5, "体积偏大（%d KB 文本）" % (size >> 10))
    if scripts > SCRIPT_LIMIT:
        note(3, "脚本偏多（%d 个）: 每一个都是要审的东西" % scripts)

    # ---- written into the files
    homes, systems = written_in(vol, records, out)
    for h in homes:
        note(3, "写死的用户路径: %s" % h)
    for s_ in systems:
        note(2, "只在某些系统上有的命令: %s；要么判断系统，要么给出替代" % s_)

    # ---- the score, for reference only
    points = sum(p for p, _ in notes)
    blocks = sum(1 for f in findings if f["floor"] == "block")
    reviews = sum(1 for f in findings if f["floor"] == "review")
    score = 100 - min(50, 25 * blocks) - min(32, 8 * reviews) - min(48, points)
    return {"measures": measures, "notes": [line for _, line in notes], "points": points, "score": max(0, score),
            "grade": next(g for least, g in GRADES if score >= least)}
