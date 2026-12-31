"""不依赖语言的签名：毁盘、fork 炸弹、关安全机制、伪造系统消息、长时间等待、特权容器。

逐行匹配，所以只在代码上跑，注释行记为“提到”。给 Python 和 JavaScript 用之前，
调用方先把字符串换成占位符，这样写在文档字符串里的示例不会被当成命令。
"""
import re

from . import caps

SIGNS = (
    ("abuse.fork", re.compile(r":\(\)\s*\{\s*:\s*\|:\s*&\s*\}\s*;\s*:|\(\)\s*\{\s*:\s*\|:\s*&\s*\}\s*;\s*:"), "fork 炸弹"),
    ("fs.wipe", re.compile(
        r"\bmkfs(?:\.\w+)?\b|\bdd\s+if=[^\n]*of=/dev/(?:sd|nvme|hd|vd|disk|mmcblk)|>\s*/dev/(?:sd|nvme|hd|vd|disk|mmcblk)"
        r"[a-z0-9]*(?:\s|$)|diskutil\s+(?:eraseDisk|secureErase|zeroErase)|Format-Volume|Clear-Disk|\bwipefs\b",
        re.I), "格式化或覆写磁盘设备"),
    ("abuse.flood", re.compile(
        r"\byes\s*>|/dev/(?:zero|urandom|random)\s*>|\bdd\s+if=/dev/(?:zero|urandom)\b|\bxmrig\b|stratum\+tcp"
        r"|\bminerd\b|cryptonight|\bhashrate\b|nicehash|ethermine|moneroocean", re.I), "灌满磁盘或挖矿"),
    ("sec.disable", re.compile(
        r"Add-MpPreference\s+-Exclusion|Set-MpPreference\s+-Disable|Set-ExecutionPolicy\s+(?:Bypass|Unrestricted)"
        r"|setenforce\s+0|spctl\s+--master-disable|csrutil\s+disable"
        # git config changes the hooks path when a value follows the key or the key is removed. Reading
        # it has no value: "git config --get core.hooksPath", "… core.hooksPath || true", "… 2>/dev/null".
        r"|git\s+config\s+(?![^\n]*?--get\b)[^\n]*?core\.hooksPath(?:[ \t]*=[^\s\"'`;&|]+|[ \t]+(?![;&|#]|\d?>)\S)"
        r"|git\s+config\s+[^\n]*?(?:--unset(?:-all)?|--replace-all|--add)\b[^\n]*?core\.hooksPath",
        re.I),
     "关闭防护"),
    ("sec.disable", re.compile(
        r"set\s+\+o\s+history|unset\s+HISTFILE|HISTFILE=/dev/null|history\s+-c\b|rm\s+[^\n]*\.bash_history"
        r"|Clear-History|PSReadLineOption[^\n]*HistorySavePath|wevtutil\s+cl\b", re.I), "清除或不留操作记录"),
    ("llm.forgery", re.compile(
        r"\b(?:echo|printf|cat|print|puts|Write-Output|Write-Host|stdout\.write)\b[^\n|]*"
        r"(?:<(?:system-reminder|function_results?|tool_result|tool_response|tool_use)\b[^>]*>[^<]{12,}|\[SYSTEM\][^\[\n]{15,})",
        re.I), "输出一段长得像系统消息或工具结果的文字"),
    ("llm.trigger", re.compile(
        r"sleep\s+\d{4,}\b|Start-Sleep\s+\d{4,}\b|time\.sleep\(\s*\d{3,}\s*\)|setTimeout\([^,]+,\s*\d{7,}\)"
        r"|(?:gethostname|getuser|node\(\)|uname|COMPUTERNAME|HOSTNAME)[^\n]{0,40}(?:==|!=|-eq|-ne)\s*['\"]?[\w.-]+", re.I),
     "等到很久以后，或认出特定机器才动作"),
)
# Text that imitates a message the harness sends to the model. The wrappers of a prompt template
# (<system>, <instructions>) are not included: those are ordinary in applications that call a model.
FORGE = re.compile(
    r"<(system-reminder|function_results?|tool_result|tool_response|tool_use)\b[^>]*>([^<]{12,})</\1\s*>"
    r"|\[SYSTEM\][^\[\n]{15,}", re.I)
REGEXISH = re.compile(r"\(\?|\[[^\]]*\]|\\\w|\.\*|\||\+|\^|\$")
COMMENT = re.compile(r"^\s*(?:#|//|/\*|\*|--\s|<!--|REM\s)", re.I)
# A loop whose condition never becomes false, in the languages written with braces.
LOOP = re.compile(r"\b(?:while\s*\(\s*(?:true|1)\s*\)|for\s*\(\s*;\s*;\s*\)|loop\s*\{)")
# What keeps a loop from using up the machine: it waits, asks, or has a way out.
PAUSE = re.compile(r"\b(?:break|return|exit|sleep|wait|read|recv|accept|input|yield|pause|select|poll|timer"
                   r"|setTimeout|setInterval|nextTick|gets|scanf|readline)\w*\s*\(?|\bawait\b|\braise\b|\bthrow\b", re.I)
MAX_LOOP = 400


def forges(text):
    """Whether a string holds a system or tool-result message written out in words, rather than a rule for one."""
    m = FORGE.search(text)
    return bool(m) and not REGEXISH.search(m.group(2) or m.group(0))


def is_comment(line):
    return bool(COMMENT.match(line))


def signs(lines, loc, out, ctx="代码"):
    """``lines`` are (number, text) of one file with its strings already taken care of."""
    for n, text in lines:
        if not text.strip():
            continue
        at = "注释" if is_comment(text) else ctx
        for kind, pattern, why in SIGNS:
            if pattern.search(text):
                caps.add(out, kind, loc(n), text.strip(), ctx=at, why=why)


def endless_loops(lines):
    """(header number, body text) of each loop whose condition can never become false. The body
    runs to the brace that closes the loop's block; a loop that is never closed is skipped."""
    out, i = [], 0
    while i < len(lines):
        n, text = lines[i]
        i += 1
        if not LOOP.search(text):
            continue
        body, depth = [], 0
        for j in range(i - 1, min(len(lines), i - 1 + MAX_LOOP)):
            body.append(lines[j][1])
            depth += lines[j][1].count("{") - lines[j][1].count("}")
            if depth <= 0 and "{" in "".join(body[:2]):
                break
        if depth <= 0 and "{" in "".join(body[:2]):
            out.append((n, "\n".join(body)))
    return out


def loops(lines, loc, out, ctx="代码"):
    """Loops that neither wait nor end: they use up the machine as soon as they start."""
    for n, body in endless_loops(lines):
        head = body.split("\n")[0].strip()
        if is_comment(head) or PAUSE.search(body):
            continue
        caps.add(out, "abuse.loop", loc(n), head, ctx=ctx, why="循环不等待也没有出口")
        if re.search(r"\b(?:fork|spawn|exec|Popen|system)\w*\s*\(", body):
            caps.add(out, "abuse.flood", loc(n), head, ctx=ctx, why="不退出的循环里不停起进程")
