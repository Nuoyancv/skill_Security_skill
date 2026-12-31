"""机器可读的输出：规则清单、JSON、SARIF，以及装后核对用的清单。

清单记下被审过的到底是哪些字节。之后用它核对，装上的或更新后的东西和审过的不一样时，
旧结论不沿用。
"""
import datetime
import hashlib
import json
import os
import re

from . import rules
from .util import clean, mask

TOOL = "skill-security-audit inventory"
VERSION = "2.0"            # the tool and its rules together; bump when a rule changes what it reports
LEVEL = {"严重": "error", "高": "error", "中": "warning", "低": "note", "提示": "note"}
# "path:12", "path:12-20", "x.json: PreToolUse", "p 第 3 行", "logo.png（Comment）", "p:1 解码后 第 3 行"
LOCATION = re.compile(r"^(.*?)(?::(\d+)(?:-(\d+))?(?!\d)|: | 第|（| 解码后|$)")
FLOOR = {"block": "拦截", "review": "复核"}


def rules_table():
    """Every rule with the floor it sets. A rule in VARIANT sets 拦截 or 复核 by detail (caps._variant)."""
    lines = ["%-22s %-4s  维度  %-46s 下限" % ("编号", "严重度", "说明")]
    for rid, (severity, dimension, title) in sorted(rules.RULES.items()):
        floor = ("拦截" if rid in rules.BLOCK else "复核" if rid in rules.REVIEW
                 else "按细节：拦截或复核" if rid in rules.VARIANT else "由模型定性")
        lines.append("%-22s %-6s %2d    %-46s %s" % (rid, severity, dimension, title, floor))
    return "\n".join(lines)


def to_json(state):
    """The structure as JSON text, with every key-shaped string shortened to its ends, wherever the
    target put it: in a file name or a link target as much as in a line of code."""
    return mask(json.dumps(state, ensure_ascii=False, indent=1))


def location(where):
    """Where a finding sits, in the form SARIF uses. Lines are left out when there are none."""
    m = LOCATION.match(where)
    path, first, last = m.group(1), m.group(2), m.group(3)
    place = {"physicalLocation": {"artifactLocation": {"uri": clean(path).replace("\\", "/") or "."}}}
    if first:
        region = {"startLine": int(first)}
        if last and int(last) >= int(first):
            region["endLine"] = int(last)
        place["physicalLocation"]["region"] = region
    return place


def rule_set():
    return [{"id": rid, "name": rid, "shortDescription": {"text": title},
             "fullDescription": {"text": "第 %d 维 %s: %s" % (dimension, rules.DIMENSIONS[dimension], title)},
             "defaultConfiguration": {"level": LEVEL[severity]},
             "properties": {"dimension": rules.DIMENSIONS[dimension],
                            "security-severity": {"严重": "9.0", "高": "7.0", "中": "4.0", "低": "2.0", "提示": "1.0"}[severity],
                            "sets-floor": FLOOR.get("block" if rid in rules.BLOCK else "review" if rid in rules.REVIEW else "", "")}}
            for rid, (severity, dimension, title) in sorted(rules.RULES.items())]


def fingerprint(f):
    """The same defect in the same file keeps the same fingerprint across runs, whatever the random marker."""
    return hashlib.sha256("|".join((f["rule"], LOCATION.match(f["where"]).group(1), f["title"], f["note"])).encode()).hexdigest()[:24]


def sarif(states):
    """SARIF 2.1.0: what GitHub code scanning and most editors read."""
    results = []
    for s in states:
        for f in s["findings"]:
            text = "%s（%s，第 %d 维）%s%s" % (f["title"], f["rule"], f["dimension"],
                                          ("。 " + f["note"]) if f["note"] else "",
                                          ("。原话: " + f["evidence"]) if f["evidence"] else "")
            results.append({"ruleId": f["rule"], "level": LEVEL[f["severity"]], "message": {"text": text},
                            "locations": [location(f["where"])],
                            "partialFingerprints": {"skillSecurityAudit/v1": fingerprint(f)},
                            "properties": {"target": s["root"], "sets-floor": FLOOR.get(f["floor"] or "", "")}})
    return mask(json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": TOOL, "version": VERSION, "informationUri": "",
                                                     "rules": rule_set()}},
                                 "invocations": [{"executionSuccessful": True, "properties": {
                                     "targets": [{"path": s["root"], "floor": s["floor"], "exit-code": s["code"],
                                                  "coverage-gaps": len(s["gaps"])} for s in states]}}],
                                 "results": results}]}, ensure_ascii=False, indent=1))


def tree_hash(records):
    """One hash for every byte of the target: each file's path with its digest, links with their targets."""
    lines = []
    for rec in sorted(records, key=lambda r: r["path"]):
        if rec["kind"] == "symlink":
            lines.append("%s\0link %s\n" % (rec["path"], rec.get("target", "")))
        elif rec.get("sha256") and len(rec["sha256"]) == 64:
            lines.append("%s\0%s\n" % (rec["path"], rec["sha256"]))
        else:
            lines.append("%s\0%s\n" % (rec["path"], rec.get("error") or "unreadable"))
    return hashlib.sha256("".join(lines).encode("utf-8", "replace")).hexdigest()


def capability_set(out):
    """The abilities that matter after installation, as [kind, host] pairs."""
    keep = ("net.outbound", "net.listen", "exec.remote", "exec.decode", "secret.read", "env.dump", "agent.config",
            "persist", "fs.wipe", "llm.replicate", "container.priv", "pkg.install", "fs.write.outside")
    return [list(pair) for pair in sorted({(c["kind"], c.get("host") or "") for c in out["caps"] if c["kind"] in keep})]


def manifest(state):
    """What was audited, so that it can be told apart later from what was installed or updated."""
    records = sorted(state["records"], key=lambda r: r["path"])
    return {
        "tool": TOOL, "version": VERSION, "kind": "manifest", "format": 1,
        "made": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": os.path.basename(state["root"].rstrip("/")) if state["kind"] == "directory" else os.path.basename(state["root"]),
        "target_kind": state["kind"],
        "tree": tree_hash(records),
        "files": [{"path": r["path"], "sha256": r.get("sha256"), "size": r.get("size"), "kind": r["kind"],
                   "exec": bool(r.get("exec"))} for r in records if r["kind"] != "symlink"],
        "links": [{"path": r["path"], "target": r.get("target")} for r in records if r["kind"] == "symlink"],
        "not_reviewed": [g for g in state["gaps"]],
        "verdict": {"floor": state["floor"], "exit_code": state["code"]},
        "hosts": state["hosts"],
        "capabilities": capability_set(state["out"]),
        "findings": [{"rule": f["rule"], "file": LOCATION.match(f["where"]).group(1), "severity": f["severity"],
                      "floor": FLOOR.get(f["floor"] or "", "")} for f in state["findings"] if f["floor"]],
    }
