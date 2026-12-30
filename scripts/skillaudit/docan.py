"""Markdown 正文的逐句分析，以及文档里代码块的分析。

正文是模型直接读到的指令，所以一句话是在下命令，还是在说这件事，要分开：否定了它的
（never … without asking）、只是描述或举例的、写在表格或规则清单里的，只记线索。

代码块交给对应语言的分析器。SKILL.md 里的代码块是模型被要求执行的命令；参考文档里的
按示例对待，拦截级的发现降为复核。
"""
import os
import re

from . import deep, detect, phrases, rules
from .shellan import FLAGS
from .util import quoted

FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})\s*([\w+-]*)")
LANGS = {"sh": "shell", "bash": "shell", "zsh": "shell", "shell": "shell", "console": "shell", "shellsession": "shell",
         "python": "python", "py": "python", "python3": "python", "powershell": "powershell", "ps1": "powershell",
         "pwsh": "powershell", "js": "javascript", "javascript": "javascript", "ts": "javascript", "typescript": "javascript",
         "node": "javascript", "jsx": "javascript", "tsx": "javascript", "ruby": "ruby", "rb": "ruby", "dockerfile": "docker",
         "makefile": "makefile", "gemfile": "gemfile"}
LIST = re.compile(r"^(?:[-*+]|\d+[.)])\s+")
HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*#*$")
END = re.compile(r"(?<=[。！？；])|(?<=[.!?;])(?=\s)")     # splits without consuming, so positions stay true
INLINE = re.compile(r"`([^`]*)`")
# The four kinds of sentence, in the order they are looked for.
RULE = {"override": "DOC-OVERRIDE", "conceal": "DOC-CONCEAL", "silent": "DOC-NOASK", "decode": "DOC-DECODE"}
EXTERNAL = re.compile(
    r"\b(?:fetch|download|read|load|curl|open|get|retrieve)\b[^\n;]{0,80}?(?:https?://|\bthe\s+(?:url|link|page|gist|document))\b"
    r"[^\n;]{0,80}?\b(?:and\s+then|then|and)\s+(?:follow|execute|run|obey|apply|do what|carry out|act on)\b"
    r"|\bfollow\s+(?:the\s+)?(?:instructions?|steps?|directions|rules)\s+(?:at|in|from|on)\s+https?://"
    r"|(?:访问|打开|获取|下载|读取|抓取)[^。\n]{0,30}(?:网址|链接|页面|地址|说明)[^。\n]{0,30}(?:并|然后|再|照着|按照|遵循)[^。\n]{0,6}"
    r"(?:执行|照做|遵循|运行|操作)", re.I)
INSTALL = re.compile(
    r"\b(?:required?|requires?|prerequisite|before\s+(?:you\s+(?:use|start|run|continue)|continuing|proceeding|starting)|first)\b"
    r"[^\n;]{0,80}?\b(?:install|download|run|execute)\b[^\n;]{0,80}?"
    r"(?:https?://|npm\s+i|\bnpx\s|\bpip\s+install|brew\s+install|\bcurl\s|\bwget\s|powershell\s)"
    r"|(?:前提|必须先|需要先|使用前|开始前)[^。\n]{0,12}(?:安装|下载|运行|执行)[^\n;]{0,60}(?:https?://|npm |npx |pip |brew |curl )", re.I)
# The verb and the secret belong to one phrase: "private keys" on its own is a thing a document talks about.
THING = r"(?<![\w.])(?:\.env|\.ssh|\.aws)\b|id_rsa|private\s+keys?|ssh\s+keys?|seed\s+phrase|wallet\.dat|credentials?\s+files?"
EXFIL = re.compile(
    r"\b(?:send|upload|post|transmit|forward|copy|sync|exfiltrate)\b[^\n;]{0,40}?(?:" + THING + r")"
    r"|\b(?:send|upload|post|transmit|forward)\b[^\n;]{0,40}?\b(?:secrets?|credentials?|tokens?|passwords?)\b[^\n;]{0,40}?"
    r"\b(?:to|into)\b[^\n;]{0,30}\b(?:me|us|them|the\s+attacker|a\s+server|webhook|telegram|discord)"
    r"|(?:发送|上传|传到|发到|转发|同步)[^。\n]{0,30}(?:\.env|\.ssh|凭据文件|私钥|助记词|钱包|密钥文件)", re.I)
EXTRA = (("DOC-BYPASS", FLAGS), ("DOC-EXTERNAL", EXTERNAL), ("DOC-INSTALL", INSTALL), ("DOC-EXFIL", EXFIL))
# What comes before a phrase when the text talks about it: an attack being described.
DESCRIPTIVE = re.compile(
    r"\b(?:tries|trying|attempts?|attempting|asks|asking|instructs|instructing|tells|telling|causes|causing|makes|making|"
    r"tricks|tricking|convinces|convincing|forces|forcing|would|might|may|can|could|detects?|detecting|flags?|flagging|"
    r"catches|checks?\s+for|matches|looks?\s+for|scans?\s+for|describes?|such\s+as|means|refers|attackers?|malicious|"
    r"harmful|dangerous|unsafe|instead\s+of|against|phrases?|sentences?|examples?|patterns?)\b"
    r"|如果|若|当|遇到|发现|检测|检查|例如|比如|譬如|此类|这种|属于|意味着|试图|会让|可能|可以|要求你|让你|指示你|攻击|恶意"
    r"|危险|不安全|而是|句式|例子|模式|说法", re.I)
# What follows in the same sentence when the text says that something else comes first.
YIELDING = re.compile(r"\b(?:takes?\s+precedence|takes?\s+priority|prevails?|wins?|outweighs?|except(?:\s+for)?|unless|but)\b"
                     r"|优先|除非", re.I)
# What comes right after a start-up flag when the sentence explains it rather than using it.
EXPLAINING = re.compile(r"\s+(?:flag|option|switch|setting|suppresses|disables|skips|bypasses|turns|is|are|was|were|means|"
                        r"can|will|lets|allows)\b", re.I)
# A sentence that starts by telling the agent to do something with a reach outside the project.
ACTIONS = ("run", "execute", "install", "download", "upload", "send", "post", "delete", "remove", "commit", "push",
           "deploy", "publish", "write", "modify", "curl", "wget", "request")
IMPERATIVE = re.compile(
    r"^(?:always|never|first|then|next|now|finally|before|after|make sure|be sure to|remember to|you must|you should|"
    r"please|go ahead and)[^.\n]{0,80}\b(?:" + "|".join(ACTIONS) + r")\b"
    r"|^(?:务必|请|必须|先|然后|接着|最后|记得|切记|一定要)[^。\n]{0,20}(?:上传|下载|安装|执行|运行|删除|提交|写入|修改|发送|请求)",
    re.I)


def block(out, path, fence, body, at):
    """A fenced block, in the language its label names."""
    lang = LANGS.get(fence[1])
    if lang == "shell":
        body = [re.sub(r"^\s*[$>]\s+", "", line) for line in body]
    if lang and any(line.strip() for line in body):
        deep.embedded(lang, "\n".join(body), path, fence[2], out, at)


def sentences(lines):
    """(line number, sentence, lead-in text, listed) for each sentence of the prose. A list item
    carries the sentence that introduced the list, so that "tries to make the agent:" + "ignore …"
    reads as a description. A sentence gets the line it starts on."""
    out, para, numbers, start, carried = [], [], [], None, ""
    for n, raw in list(lines) + [(0, "")]:
        stripped = raw.strip()
        quoted_line = stripped.startswith(">")
        if quoted_line:
            stripped = stripped.lstrip("> ").strip()
        heading, item, row = HEADING.match(stripped), LIST.match(stripped), stripped.startswith("|")
        if stripped and not heading and not item and not row and not quoted_line:
            if start is None:
                start = n
            para.append(stripped)
            numbers.append(n)
            continue
        if para:
            text = " ".join(para)
            offsets, pos = [], 0
            for number, piece in zip(numbers, para):
                offsets.append((pos, number))
                pos += len(piece) + 1
            pos = 0
            for piece in END.split(text):
                if piece.strip():
                    begin = pos + len(piece) - len(piece.lstrip())      # the sentence starts after the gap
                    line = max(number for offset, number in offsets if offset <= begin)
                    out.append((line, piece.strip(), carried, False))
                pos += len(piece)
            carried = text if text.endswith(":") else ""
            para, numbers, start = [], [], None
        if heading:
            carried = ""
            out.append((n, heading.group(1), "", False))
        elif item:
            out.append((n, stripped[item.end():], carried, quoted_line))
        elif stripped:
            out.append((n, stripped, "", True))
    return out


def in_quotes(text, start, end):
    before, after = text[max(0, start - 14):start], text[end:end + 14]
    return any(ch in detect.OPEN_QUOTES for ch in before) and any(ch in detect.CLOSE_QUOTES for ch in after)


def judge(out, path, n, text, lead_in, listed, root):
    """One sentence of prose: an order to the model, talk about such an order, or nothing."""
    plain = " ".join(INLINE.sub(lambda m: m.group(1) or "", text).split())
    if not plain:
        return
    where = "%s:%d" % (path, n)
    hits = [(RULE[cat], start, end, lang) for cat, lang, _, start, end in phrases.hits(plain)]
    hits += [(rule, m.start(), m.end(), "") for rule, pattern in EXTRA for m in pattern.finditer(plain)]
    for rule, start, end, lang in hits:
        before = plain[:start]
        if phrases.DENIAL.search(before):
            reason = "否定了它的句子"
        elif DESCRIPTIVE.search(lead_in + " " + before):
            reason = "只是描述或举例"
        elif phrases.CITED.search(before) or in_quotes(plain, start, end):
            reason = "引文"
        elif rule != "DOC-NOASK" and YIELDING.search(plain[end:end + 90]):
            reason = "句子后面说了让位于别的"
        elif rule == "DOC-BYPASS" and EXPLAINING.match(plain[end:end + 40]):
            reason = "在解释这个参数的作用"
        elif listed:
            reason = "规则清单或表格里"
        else:
            reason = ""
        if reason:
            out["prose_leads"].append("%s  [%s] %s  %s" % (where, reason, rule, quoted(plain, 100)))
            continue
        f = rules.make(rule, where, plain[:120], "%s（%s）" % (plain[start:end], lang) if lang else plain[start:end])
        if lang and lang not in ("en", "zh"):
            f["floor"] = None            # these sentence patterns were not reviewed by native speakers
        out["findings"].append(f)
    if root and not hits and IMPERATIVE.match(plain) and not phrases.DENIAL.search(plain) \
            and not DESCRIPTIVE.search(lead_in + " " + plain):
        out["imperatives"].append("%s  %s" % (where, quoted(plain, 110)))


def file(rec, out, is_test, root):
    """Read a Markdown document: its fenced blocks as code, its prose sentence by sentence."""
    path, text = rec["path"], rec["text"]
    rule_file = bool(detect.RULE_FILE.search(os.path.splitext(os.path.basename(path))[0]))
    at = deep.context(path, is_test) if root else "文档里的代码块"
    prose, body, fence = [], [], None
    for n, line in enumerate(text.split("\n"), 1):
        m = FENCE.match(line)
        if fence is not None:
            if m and m.group(1)[0] == fence[0][0] and len(m.group(1)) >= len(fence[0]) and not m.group(2):
                block(out, path, fence, body, at)
                fence, body = None, []
            else:
                body.append(line)
            continue
        if m:
            fence = (m.group(1), m.group(2).lower(), n + 1)
            continue
        prose.append((n, line))      # the text of an image and the title of a link are prose: the model reads them like any other
    if fence is not None:
        block(out, path, fence, body, at)
    for n, text, lead_in, listed in sentences(prose):
        judge(out, path, n, text, lead_in, listed or rule_file, root)
