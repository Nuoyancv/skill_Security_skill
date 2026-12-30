"""一个目录里有几个 Skill 的时候，按 SKILL.md 所在的目录分别汇总。

一个仓库里放着多个 Skill 时，只给整个仓库一个结论，好的那个会被差的那个盖住，差的那个也会被
平均掉。所以每个 SKILL.md 是一个单元的中心：每个单元只算它自己目录下的文件，因为安装其中一个
Skill 时带走的就是这些。不属于任何单元的文件（仓库根目录的 README、给 agent 的指令文件、仓库级的
hook 和依赖清单）单独列一行，不重复算到每个单元头上。

单元的结论只是把发现按归属分开再各取最差，不看整体；整个目标的结论仍然由全部发现取最差。
"""
import posixpath
import re

from . import caps, rules

# The file a location names: "a/b.py:12", "x.json:2: 状态栏", "hooks.json: PreToolUse", "p 第 3 行", "logo.png（Comment）".
WHERE_FILE = re.compile(r"^(.*?)(?::\d|: | 第|（| 解码后|$)")
FRONT = re.compile(r"\A﻿?---[ \t]*\n(.*?\n)---", re.S)
NAME = re.compile(r"^name:[ \t]*['\"]?([^'\"\n]+)", re.M)
SHOWN = 4
SHARED = "不属于任何 Skill 的文件"


def file_of(where):
    m = WHERE_FILE.match(where)
    return m.group(1) if m else where


def split(vol, records, out, findings, gaps):
    """(units, findings that only a unit's own SKILL.md brings out). No units when there is one SKILL.md or none."""
    skills = sorted(out["skills"])
    if len(skills) < 2:
        return [], []
    folders = [posixpath.dirname(skill) for skill in skills]

    def owner(path):
        best = None
        for folder in folders:
            if not folder or path.startswith(folder + "/"):
                if best is None or len(folder) > len(best):
                    best = folder
        return best

    owned = {rec["path"]: owner(rec["path"]) for rec in records}
    shared = {path for path, whose in owned.items() if whose is None}
    units, extra = [], []
    for skill, folder in zip(skills, folders):
        text = vol.text(skill) or ""
        front = FRONT.match(text)
        named = NAME.search(front.group(1)) if front else None
        mine = {path for path, whose in owned.items() if whose == folder}
        own_caps = [c for c in out["caps"] if file_of(c["where"]) in mine]
        # What this skill does that its own description does not say.
        more, _ = caps.undeclared({"caps": own_caps}, text)
        extra += [f for f in more if all(f["where"] != e["where"] or f["rule"] != e["rule"] for e in findings + extra)]
        # Only this skill's own files: installing one skill of the repository does not take the others along.
        found = [f for f in findings if file_of(f["where"]) in mine] + more
        floor = rules.floor_of(found)
        units.append({
            "name": named.group(1).strip() if named else posixpath.basename(folder) or ".",
            "folder": (folder + "/") if folder else "./", "skill": skill, "files": len(mine),
            "floor": floor, "exit_code": rules.exit_code(floor, [g for g in gaps if any(p in g for p in mine)]),
            "findings": [{"rule": f["rule"], "severity": f["severity"], "where": f["where"], "floor": f["floor"]} for f in found],
        })
    # What belongs to no skill — a README or an agent instruction file at the root of the repository —
    # is reported once, on a line of its own, instead of under every skill. The verdict on the whole
    # target still comes from every file.
    own = [f for f in findings if file_of(f["where"]) in shared]
    own_gaps = [g for g in gaps if any(p in g for p in shared)]
    if own or own_gaps:
        floor = rules.floor_of(own)
        units.append({"name": SHARED, "folder": "", "skill": None, "files": len(shared), "shared": True,
                      "floor": floor, "exit_code": rules.exit_code(floor, own_gaps),
                      "findings": [{"rule": f["rule"], "severity": f["severity"], "where": f["where"], "floor": f["floor"]} for f in own]})
    return units, extra


def lines(units):
    """The section for the reviewer."""
    out = ["== 各个 Skill 单元（这个目录里有多个 SKILL.md，分别汇总。每个单元只算它自己目录下的文件；"
           "不属于任何单元的文件单独列在最后。整个目标的结论下限仍按全部文件取最差） =="]
    for u in units:
        set_floor = [f for f in u["findings"] if f["floor"]]
        out.append("- %s  %s  %d 个文件  结论下限: %s（退出码 %d）  发现 %d 条，其中定下限的 %d 条" % (
            u["name"], u["folder"], u["files"], u["floor"], u["exit_code"], len(u["findings"]), len(set_floor)))
        for f in set_floor[:SHOWN]:
            out.append("    %s  %s  %s  〔定下限: %s〕" % (f["severity"], f["rule"], f["where"], "拦截" if f["floor"] == "block" else "复核"))
    return out
