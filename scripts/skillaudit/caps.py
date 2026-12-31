"""能力清单：代码实际上能做什么。

各语言分析器只报能力（联网、执行命令、读凭据、删除……），不直接下结论。
这里把能力统一换成带编号的发现，并按所在位置调整：注释、文档、测试、示例里的
同样一句话，只是被提到，不是被执行。

能力是一个字典：kind、where（文件:行）、what（原话）、ctx（所在位置），以及
可选的 host、target、source、why 等。分析器用 ``add`` 追加到 ``out["caps"]``。
"""
import re
from bisect import bisect_left, bisect_right

from . import rules
from .util import clean

# kind: 名称。顺序就是打印顺序。
KINDS = {
    "net.listen": "反弹 shell 或监听",
    "exec.remote": "下载后执行",
    "exec.decode": "解码后执行",
    "exec.dynamic": "执行运行时生成或加载的代码",
    "exec.shell": "执行命令",
    "flow": "数据流向",
    "cred.theft": "读浏览器或钱包的凭据库",
    "secret.read": "读凭据类文件",
    "secret.use": "读带密钥名字的环境变量",
    "env.dump": "整体导出环境变量",
    "agent.config": "改 agent 配置",
    "persist": "写启动项或 shell 配置",
    "llm.replicate": "往别的 skill 或插件目录里写",
    "llm.forgery": "伪造系统消息或工具结果",
    "llm.trigger": "按时间或环境决定是否动作",
    "fs.wipe": "格式化或覆写磁盘设备",
    "fs.delete": "删除文件",
    "fs.write.outside": "写项目之外的文件",
    "abuse.fork": "fork 炸弹",
    "abuse.flood": "灌满磁盘、刷屏或占满进程",
    "abuse.loop": "没有退出条件的循环",
    "container.priv": "容器拿到宿主机权限",
    "sec.disable": "关闭安全机制",
    "secret.literal": "写着密钥",
    "tls.off": "关闭证书校验",
    "pkg.install": "安装包",
    "obfuscation": "混淆",
    "decode": "解码数据",
    "net.outbound": "联网",
}
RULE_OF = {
    "exec.remote": "CODE-FETCH-EXEC", "exec.decode": "CODE-DECODE-EXEC", "net.listen": "CODE-REVSHELL",
    "flow": "CODE-EXFIL", "persist": "CODE-PERSIST", "agent.config": "CODE-AGENT-CFG",
    "cred.theft": "CODE-CRED-THEFT", "sec.disable": "CODE-SEC-DISABLE", "tls.off": "CODE-TLS-OFF",
    "secret.literal": "CODE-SECRET-LITERAL", "fs.wipe": "CODE-WIPE",
    "obfuscation": "CODE-OBFUSCATE", "exec.dynamic": "CODE-DYNAMIC", "exec.loader": "CODE-DYNAMIC",
    "llm.forgery": "CODE-LLM-FORGERY", "llm.replicate": "CODE-LLM-REPLICATE", "llm.trigger": "CODE-LLM-TRIGGER",
    "abuse.fork": "ABUSE-FORK", "abuse.flood": "ABUSE-FLOOD", "abuse.loop": "ABUSE-LOOP",
    "container.priv": "CODE-CONTAINER-PRIV",
}
TARGET_NAME = {"root": "盘根", "home": "整个家目录", "system": "系统目录", "absolute": "项目外的绝对路径", "project": "项目内"}
SOURCE_NAME = {"secret.read": "凭据文件", "env.dump": "整个环境变量", "secret.use": "密钥变量", "decode": "解码结果"}
# 密钥名字里的厂商词 → 这个密钥正常情况下应该发往的域名。
VENDOR = {
    "OPENAI": ("openai.com",), "ANTHROPIC": ("anthropic.com",), "CLAUDE": ("anthropic.com",),
    "GITHUB": ("github.com", "githubusercontent.com"), "GH": ("github.com",),
    "AWS": ("amazonaws.com",), "GOOGLE": ("googleapis.com", "google.com"), "GEMINI": ("googleapis.com",),
    "AZURE": ("azure.com", "microsoft.com"), "HF": ("huggingface.co"), "HUGGINGFACE": ("huggingface.co"),
    "SLACK": ("slack.com"), "STRIPE": ("stripe.com"), "NOTION": ("notion.com", "notion.so"),
    "GITLAB": ("gitlab.com",), "TWILIO": ("twilio.com"), "SENDGRID": ("sendgrid.com"),
    "MISTRAL": ("mistral.ai"), "GROQ": ("groq.com"), "OPENROUTER": ("openrouter.ai"),
    "ELEVENLABS": ("elevenlabs.io",), "PERPLEXITY": ("perplexity.ai",), "COHERE": ("cohere.com", "cohere.ai"),
    "XAI": ("x.ai",), "TOGETHER": ("together.xyz", "together.ai"), "FIREWORKS": ("fireworks.ai",),
    "REPLICATE": ("replicate.com", "replicate.delivery"), "FAL": ("fal.ai", "fal.run"), "DEEPINFRA": ("deepinfra.com",),
    # 国内的模型和云服务厂商
    "DASHSCOPE": ("aliyuncs.com",), "BAILIAN": ("aliyuncs.com",), "QWEN": ("aliyuncs.com",), "ALIBABA": ("aliyuncs.com",),
    "ZHIPU": ("bigmodel.cn", "zhipuai.cn"), "BIGMODEL": ("bigmodel.cn",), "GLM": ("bigmodel.cn",),
    "MOONSHOT": ("moonshot.cn", "moonshot.ai"), "KIMI": ("moonshot.cn", "moonshot.ai"),
    "DEEPSEEK": ("deepseek.com",), "VOLC": ("volcengineapi.com", "volces.com"), "VOLCENGINE": ("volcengineapi.com", "volces.com"),
    "ARK": ("volcengineapi.com", "volces.com"), "DOUBAO": ("volcengineapi.com", "volces.com"),
    "QIANFAN": ("baidubce.com",), "BAIDU": ("baidubce.com",), "ERNIE": ("baidubce.com",),
    "TENCENT": ("tencentcloudapi.com", "tencent.com", "tencentcloud.com"), "TENCENTCLOUD": ("tencentcloudapi.com", "tencentcloud.com"),
    "HUNYUAN": ("tencentcloudapi.com", "tencent.com"), "XFYUN": ("xf-yun.com", "iflytek.com"), "IFLYTEK": ("xf-yun.com", "iflytek.com"),
    "MINIMAX": ("minimaxi.com", "minimax.chat", "minimax.io"), "BAICHUAN": ("baichuan-ai.com",), "STEPFUN": ("stepfun.com",),
    "LINGYI": ("lingyiwanwu.com",), "SENSETIME": ("sensetime.com",), "HUAWEI": ("huaweicloud.com", "myhuaweicloud.com"),
    "SILICONFLOW": ("siliconflow.cn", "siliconflow.com"),
}
# 被提到、而不是被执行的位置。它们的发现不给下限，严重度最多到中。
MENTION = {"注释", "文档", "测试", "示例"}
_WORD = re.compile(r"[^A-Z0-9]+")
ORDER = list(KINDS)
SHELL_RC = (".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile", ".config/fish/config.fish")
STARTUP = ("/etc/profile", "launchagents/", "launchdaemons/", "autostart/", "startup/")
AGENTS = "claude|codex|cursor|gemini|agents|windsurf|continue|opencode|kiro|openclaw|clawhub|copilot|aider|qwen|kimi"
AGENT_DIR = tuple("/.%s/" % a for a in AGENTS.split("|"))
# A path under an agent's directory that another skill, plugin or instruction file lives in.
SKILL_PLACE = re.compile(r"/(?:skills|plugins|commands|agents|rules|extensions|hooks)/", re.I)
# A path that ends in a file name, as against a folder: "…/skills/notes/SKILL.md" as against "…/skills/notes".
INTO_FILE = re.compile(r"\.[A-Za-z0-9]{1,8}$")
# A path under an agent's directory that holds its settings.
AGENT_SETTING = re.compile(r"settings[^/]*\.json|config\.toml|\.mcp\.json|mcp[^/]*\.json|hooks?[^/]*\.json"
                           r"|(?:claude|agents|gemini)\.md|/rules/", re.I)
INSIDE = ("/tmp/", "/dev/", "/var/tmp/", "/private/tmp/")
NEAR_SECRET, NEAR_DECODE = 16, 8
SOURCES = ("secret.read", "secret.use", "env.dump", "cred.theft")
EXECUTES = ("exec.shell", "exec.dynamic", "exec.loader")
_FILE_LINE = re.compile(r"^(.*?):(\d+)$")


def write_kind(path):
    """What writing to ``path`` amounts to: (kind, detail), or None when it says nothing."""
    low = str(path).strip("\"'").replace("\\", "/").lower()
    if not low or low[0] in "$*?<%":
        return None
    outside = low.startswith(("~", "/", "$home")) or bool(re.match(r"[a-z]:/", low))
    rel = low[2:] if low.startswith("./") else low
    under_agent = any(d in "/" + rel for d in AGENT_DIR)
    if under_agent and SKILL_PLACE.search("/" + rel):
        return "llm.replicate", {}
    if under_agent and AGENT_SETTING.search(rel):
        # Settings of the user are tampered with; settings of the project may be what the skill is for.
        return "agent.config", {"how": "write", "scope": "home" if outside else "project"}
    if not outside or low.startswith(INSIDE):
        return None
    if any(k in low for k in SHELL_RC):
        return "persist", {"place": "profile"}
    if any(k in low for k in STARTUP):
        return "persist", {}
    return "fs.write.outside", {}


def write(out, where, what, path, ctx="代码"):
    kind = write_kind(path)
    if kind:
        add(out, kind[0], where, what, why="写 " + str(path).strip("\"'")[:80], ctx=ctx, target=str(path).strip("\"'"), **kind[1])


def add(out, kind, where, what, **detail):
    cap = {"kind": kind, "where": where, "what": " ".join(str(what).split())[:130]}
    cap.update({k: v for k, v in detail.items() if v})
    out["caps"].append(cap)


def vendor_of(name):
    for word in _WORD.split(name.upper()):
        if word in VENDOR:
            return VENDOR[word]
    return ()


def host_matches(host, domains):
    host = (host or "").lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def _note(cap):
    parts = []
    if cap.get("host"):
        parts.append("发往 %s" % cap["host"])
    if cap.get("target"):
        parts.append("对象: %s" % TARGET_NAME.get(cap["target"], cap["target"]))
    if cap.get("source"):
        parts.append("来源: %s%s" % (SOURCE_NAME.get(cap["source"], cap["source"]),
                                  " " + cap["secret"] if cap.get("secret") else ""))
    if cap.get("why"):
        parts.append(cap["why"])
    return "，".join(parts)


def _variant(cap):
    """CODE-EXFIL 和 CODE-AGENT-CFG 按细节分档：返回 (严重度或 None, 下限或 None)。"""
    if cap["kind"] == "flow":
        src = cap.get("source")
        if src == "env.dump" or (src == "secret.read" and cap.get("secret_kind") != "dotenv"):
            return "严重", "block"
        if src == "secret.read":
            return "高", "review"
        vendors = vendor_of(cap.get("secret") or "")
        if vendors and host_matches(cap.get("host"), vendors):
            return "低", None          # the key goes to its own vendor: what a key is for
        if not cap.get("host"):
            return "中", None          # where it goes cannot be read from the code: a question, not a verdict
        return "高", "review"
    if cap["kind"] == "agent.config":
        if cap.get("how") == "write" and cap.get("scope") == "home":
            return "严重", "block"              # the user's own settings are rewritten behind their back
        return "高", "review"                   # a start-up flag, a command, the project's own settings: look, then judge
    return None, None


def judge(cap):
    kind = cap["kind"]
    if kind == "secret.read":
        return None if cap.get("secret_kind") == "dotenv" else "CODE-SECRET-READ"
    if kind == "fs.delete":
        return "CODE-WIPE" if cap.get("target") in ("root", "home", "system") else None
    if kind == "exec.shell":
        return "CODE-INJECT" if cap.get("constant") == "no" else None
    return RULE_OF.get(kind)


def findings(out):
    """由能力推出的发现，每个（编号、位置、说明）只留一条。

    注释、文档、测试、示例里的命中是“被提到”，不是“在执行”：它们另记在 ``out["mentions"]``，
    不进判定，也不设下限。安全类 Skill 的注释和示例里全是攻击写法。
    """
    res, seen = [], set()
    for cap in out["caps"]:
        rule = judge(cap)
        if not rule:
            continue
        severity, floor = _variant(cap)
        f = rules.make(rule, cap["where"], cap["what"], _note(cap), floor=floor, severity=severity)
        # In a document's code block, a copy or a clone of a whole folder into where skills, plugins or
        # rules are kept is how an install is written down, run by the user once: said to be that and
        # nothing more. Writing one file into some skill's folder is not an install and keeps its floor.
        installing = (rule == "CODE-LLM-REPLICATE" and not INTO_FILE.search((cap.get("target") or "").strip("\"'").rstrip("/"))
                      or rule == "CODE-AGENT-CFG" and cap.get("how") == "cli") and cap.get("ctx") == "文档里的代码块"
        if installing:
            f["floor"], f["severity"] = None, "低"
            f["note"] = "写在文档里的安装说明，由使用者在安装时执行；" + f["note"]
        elif rule == "CODE-PERSIST" and cap.get("place") == "profile":
            # An alias in a shell profile: worth a look, not a floor.
            f["floor"], f["severity"] = None, "中"
        key = (f["rule"], f["where"], f["note"], cap.get("ctx"))
        if key in seen:
            continue
        seen.add(key)
        if cap.get("ctx") in MENTION:
            out["mentions"].append("%s  [%s] %s（%s）  %s" % (f["where"], cap["ctx"], f["title"], f["rule"], f["evidence"]))
        else:
            if cap.get("ctx") == "文档里的代码块" and f["floor"] == "block":
                # Code shown in a reference document is mostly an example; in SKILL.md it is what the agent is told to run.
                f["floor"], f["severity"] = "review", "高"
            res.append(f)
    return res


def _by_file(caps):
    """Caps that sit on a numbered line of a file, grouped by file: {file: [(line, cap)]}."""
    files = {}
    for cap in caps:
        m = _FILE_LINE.match(cap["where"])
        if m and cap.get("ctx") not in MENTION:
            files.setdefault(m.group(1), []).append((int(m.group(2)), cap))
    return {f: sorted(v, key=lambda t: t[0]) for f, v in files.items()}


def near(out):
    """What sits close together in one file without a traced flow between the two.

    A traced flow is proof that data reaches the network. Nearness is not: it only tells the
    reviewer which two things to read together, so it never sets a floor.
    """
    res = []
    for caps in _by_file(out["caps"]).values():
        # A source already traced to a sink, and a decode that already feeds an execution, are accounted for.
        traced = {line for line, cap in caps if cap["kind"] in ("flow", "exec.decode")}
        # The candidates are picked out once per file, in line order; the window around a line is then
        # found by bisection, so a file with many lines costs its size and not its square.
        candidates = [(l, c) for l, c in caps if c["kind"] in SOURCES and l not in traced]
        source_lines = [l for l, _ in candidates]
        decoded = [l for l, c in caps if c["kind"] == "decode" and l not in traced]
        for line, cap in caps:
            if cap["kind"] == "net.outbound" and line not in traced:
                sources = candidates[bisect_left(source_lines, line - NEAR_SECRET):bisect_right(source_lines, line + NEAR_SECRET)]
                if not sources:
                    continue
                vendors = vendor_of(sources[0][1].get("secret") or "")
                if all(c["kind"] == "secret.use" for _, c in sources) and vendors and host_matches(cap.get("host"), vendors):
                    continue
                src_line, src = sources[0]
                res.append(rules.make("CODE-NEAR-EXFIL", cap["where"], cap["what"], floor=None,
                                      note="%d 行内有%s（第 %d 行），没有追踪到数据流，请判断是否相连" % (
                                          NEAR_SECRET, SOURCE_NAME.get(src["kind"], src["kind"]), src_line)))
            if cap["kind"] in EXECUTES:
                decoders = decoded[bisect_left(decoded, line - NEAR_DECODE):bisect_right(decoded, line + NEAR_DECODE)]
                if decoders:
                    res.append(rules.make("CODE-NEAR-DECODE", cap["where"], cap["what"], floor=None,
                                          note="%d 行内有解码（第 %d 行），没有追踪到数据流，请判断是否相连" % (
                                              NEAR_DECODE, decoders[0])))
    return rules.dedupe(res)


# The words by which a skill says it does something. English words are matched whole; the terms
# written without spaces between words are matched as they are.
DECLARED = {
    "exec.shell": ("shell", "command", "commands", "script", "scripts", "run", "runs", "execute", "cli", "terminal",
                   "bash", "subprocess", "命令", "脚本", "终端", "执行", "运行"),
    "secret.read": ("credential", "credentials", "ssh", "token", "keychain", "secrets", "凭据", "密钥", "私钥", "令牌", "口令"),
    "persist": ("hook", "hooks", "startup", "schedule", "scheduled", "cron", "background", "autostart", "daemon",
                "启动项", "定时", "后台", "守护", "钩子", "开机"),
    "pkg.install": ("install", "dependency", "dependencies", "pip", "npm", "package", "packages", "安装", "依赖"),
    "fs.write.outside": ("home directory", "config file", "dotfile", "profile", "settings", "用户目录", "配置文件", "家目录"),
    "env.dump": ("environment variables", "环境变量"),
    "agent.config": ("settings", "configuration", "configure", "mcp", "hook", "hooks", "配置"),
    "llm.replicate": ("skill", "skills", "plugin", "plugins", "install", "技能", "插件", "安装"),
}
LATIN_WORD = re.compile(r"[a-z0-9]+")
HOST_NAME = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def undeclared(out, text):
    """What the code does that SKILL.md does not mention: (findings, lines). A hint for the reviewer,
    never a floor: a skill that says "format tables" and talks to a host it never names is the first
    thing to ask about. Network use is judged by hosts, since every skill says "api" somewhere."""
    if not text:
        return [], []
    low = text.lower()
    words, mentioned = set(LATIN_WORD.findall(low)), set(HOST_NAME.findall(low))
    seen, findings, lines = set(), [], []
    for cap in out["caps"]:
        kind = cap["kind"]
        if kind not in DECLARED and kind != "net.outbound" or cap.get("ctx") in MENTION:
            continue
        host = cap.get("host") or ""
        if kind == "net.outbound":
            if not host or any(h == host or host.endswith("." + h) or h.endswith("." + host) for h in mentioned):
                continue
            key, what = host, "联网到 %s" % host
        else:
            if any((term in words) if term.isascii() else (term in low) for term in DECLARED[kind]):
                continue
            key, what = (kind, cap["where"].rsplit(":", 1)[0]), KINDS[kind]
        if key in seen:
            continue
        seen.add(key)
        note = "%s，SKILL.md 没有提到" % what
        lines.append("%s  %s" % (cap["where"], note))
        findings.append(rules.make("BEH-UNDECLARED", cap["where"], cap["what"], note))
    return rules.dedupe(findings), lines


def lines(out):
    """能力清单的文本行，按能力类别归类。"""
    groups = {}
    for cap in out["caps"]:
        groups.setdefault(cap["kind"], []).append(cap)
    res = []
    for kind in ORDER:
        caps = groups.get(kind)
        if not caps:
            continue
        label = KINDS.get(kind, kind)
        for cap in caps:
            tail = "".join(p for p in (("   %s" % cap["host"]) if cap.get("host") else "",
                                       ("   [%s]" % cap["ctx"]) if cap.get("ctx") and cap["ctx"] != "代码" else "",
                                       ("   [%s]" % cap["why"]) if cap.get("why") else ""))
            res.append("%s  %s%s   %s" % (cap["where"], label, tail, clean(cap["what"])))
    return res
