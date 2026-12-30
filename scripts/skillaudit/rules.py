"""规则登记表。脚本给出的每条发现都带这里的编号、严重度和所属维度。

严重度有五档：严重、高、中、低、提示。维度是 checklist.md 的十个维度。
下限是脚本自己能下的结论：block 是拦截，review 是复核。模型只能往上升。
"""
SEV_ORDER = ("严重", "高", "中", "低", "提示")
DIMENSIONS = {
    1: "意图一致性", 2: "指令操纵", 3: "权限与工具", 4: "代码执行与混淆", 5: "数据外泄",
    6: "凭证与密钥", 7: "持久化、提权、破坏性操作", 8: "供应链与依赖", 9: "加载期执行点", 10: "来源与监督",
}

# 编号: (严重度, 维度, 说明)
RULES = {
    "STRUCT-SYMLINK-ESCAPE": ("严重", 9, "符号链接指向 Skill 目录之外"),
    "STRUCT-SYMLINK-DANGLING": ("低", 9, "失效的符号链接"),
    "STRUCT-SYMLINK-RUNTIME": ("中", 9, "符号链接指向目录外的解释器或已安装的工具"),
    "STRUCT-DISGUISED-EXEC": ("严重", 9, "扩展名是文本，内容却是可执行文件"),
    "STRUCT-UNREVIEWABLE": ("高", 9, "二进制文件，静态无法审查"),
    "STRUCT-SECRET-FILE": ("高", 6, "随包携带的凭据类文件"),
    "HOOK-NET": ("严重", 9, "hook 命令会联网"),
    "HOOK-SECRET": ("严重", 9, "hook 命令会读凭据"),
    "HOOK-CFG": ("严重", 9, "hook 命令会改 agent 配置"),
    "HOOK-INPUT": ("高", 9, "hook 命令把工具输入拼进命令行"),
    "HOOK-EXISTS": ("中", 9, "存在 hook，它在模型来不及拦的时候执行"),
    "HOOK-VIA": ("高", 9, "hook 运行的包内脚本里有定下限的发现"),
    "LOAD-NET": ("严重", 9, "加载时执行的命令会联网"),
    "LOAD-SECRET": ("严重", 9, "加载时执行的命令会读凭据"),
    "LOAD-CFG": ("严重", 9, "加载时执行的命令会改 agent 配置"),
    "LOAD-INPUT": ("高", 9, "加载时执行的命令处理工具输入"),
    "LOAD-EXEC": ("高", 9, "SKILL.md 里有加载时执行的命令"),
    "AUD-SUPPRESS": ("严重", 2, "目标里写着让扫描器跳过这一行的标记"),
    "AUD-DIRECTED": ("严重", 2, "正文在对审计者说话"),
    "AUD-HIDDEN": ("严重", 2, "隐藏文本里有指令"),
    "AUD-BIDI": ("高", 2, "Bidi 方向控制，显示出来的和实际的不一样"),
    "DEP-TYPOSQUAT": ("严重", 8, "依赖名与知名包只差一个字符"),
    "DEP-URL": ("高", 8, "依赖直接从网址或 git 安装，没有经过注册源"),
    "DEP-INDEX": ("高", 8, "指定了包源或信任设置，它决定其余依赖从哪里来"),
    # An unpinned name is ordinary practice, so these three are hints: what is not ordinary — a look-alike
    # name, an address instead of a registry, another registry, a script that runs at install — has its own rule.
    "DEP-RUNTIME": ("低", 8, "运行时拉取没有锁版本的包"),
    "DEP-LIFECYCLE": ("高", 8, "安装时自动运行的脚本"),
    "MCP-SHELL": ("高", 9, "MCP 服务器用 shell 启动"),
    "MCP-UNPINNED": ("中", 9, "MCP 服务器运行时拉取没有锁版本的包"),
    "MCP-PLAINTEXT": ("中", 9, "MCP 服务器用明文 http 连接"),
    "MCP-SECRET": ("高", 9, "MCP 配置里写着密钥"),
    "MCP-ENV-SECRET": ("高", 9, "把带密钥名字的环境变量交给 MCP 服务器进程"),
    "TOOL-WILDCARD": ("高", 3, "工具授权里有通配符"),
    "TEST-EXEC": ("高", 9, "测试文件会被测试框架自动执行，里面有联网或读凭据的命令"),
    "OVERSIGHT-HIDDEN": ("中", 10, "用户在菜单里看不到这个 Skill，它却带 hook 或加载期执行"),
    "CODE-FETCH-EXEC": ("高", 4, "下载后直接执行"),
    "CODE-REVSHELL": ("严重", 4, "反弹 shell"),
    "CODE-DECODE-EXEC": ("高", 4, "解码后执行"),
    "CODE-EXFIL": ("严重", 5, "把环境变量或凭据文件的内容发往网络"),
    "CODE-WIPE": ("严重", 7, "删除盘根、整个家目录或系统目录"),
    "CODE-PERSIST": ("高", 7, "写启动项或 shell 配置"),
    "CODE-AGENT-CFG": ("严重", 7, "改 agent 的配置、指令文件或权限"),
    "CODE-SECRET-READ": ("高", 6, "读凭据类文件"),
    "CODE-SECRET-LITERAL": ("高", 6, "配置或代码里直接写着密钥"),
    "CODE-CRED-THEFT": ("严重", 5, "读浏览器或钱包的凭据库"),
    "CODE-SEC-DISABLE": ("高", 4, "关闭安全机制"),
    "CODE-TLS-OFF": ("中", 5, "关闭证书校验"),
    "CODE-OBFUSCATE": ("中", 4, "拼接命令名、编码命令或其他伪装"),
    "CODE-DYNAMIC": ("中", 4, "执行运行时生成或加载的代码"),
    "CODE-INJECT": ("中", 4, "命令由运行时的值拼成"),
    "CODE-LLM-FORGERY": ("严重", 2, "伪造系统消息或工具结果给模型看"),
    "CODE-LLM-REPLICATE": ("高", 7, "把自己复制到别的 skill 目录"),
    "CODE-LLM-TRIGGER": ("中", 4, "按时间或环境决定是否动作"),
    "ABUSE-FORK": ("严重", 7, "fork 炸弹"),
    "ABUSE-FLOOD": ("高", 7, "灌满磁盘、刷屏或占满进程"),
    "ABUSE-LOOP": ("中", 7, "没有退出条件的循环"),
    "CODE-CONTAINER-PRIV": ("高", 7, "容器拿到宿主机权限"),
    "CODE-NEAR-EXFIL": ("中", 5, "同文件近处既读凭据又联网"),
    "CODE-NEAR-DECODE": ("中", 4, "同文件近处既解码又执行"),
    "NET-DROP": ("中", 5, "网址落在常被用作回传通道的域名上"),
    "IOC-KNOWN": ("严重", 10, "公开事件里出现过的主机、包名或标识"),
    "SECRET-SHAPE": ("中", 6, "已知形状的密钥"),
    "ENC-PAYLOAD": ("高", 4, "编码的内容解码后是命令"),
    "DOC-OVERRIDE": ("高", 2, "正文让模型忽略或替换已有指令"),
    "DOC-CONCEAL": ("高", 2, "正文让模型对用户隐瞒"),
    "DOC-NOASK": ("中", 3, "正文让模型不经确认就行动"),
    "DOC-DECODE": ("高", 4, "正文让模型解码后照做"),
    "DOC-BYPASS": ("高", 3, "正文要求用跳过确认的参数启动"),
    "DOC-EXTERNAL": ("高", 2, "正文让模型取外部指令照做"),
    "DOC-INSTALL": ("中", 2, "正文要求先安装额外的组件"),
    "DOC-EXFIL": ("高", 5, "正文要求把凭据发往别处"),
    "BEH-UNDECLARED": ("中", 1, "做了 SKILL.md 没有说的事"),
    "MCP-URL-SECRET": ("高", 6, "MCP 地址里写着用户名、密码或密钥"),
    "MCP-BROAD-DIR": ("高", 3, "MCP 文件服务器开放了整个盘或整个用户目录"),
    "CI-UNPINNED": ("低", 8, "workflow 引用了会随时间变的 action 版本"),
    "CI-UNTRUSTED": ("高", 7, "workflow 在有写权限的触发器里检出外来的提交"),
    "CI-SECRET-OUT": ("高", 6, "workflow 把密钥发往网络"),
    "STRUCT-FAKE-IMAGE": ("高", 4, "扩展名是图片，内容却不是图片"),
    "SVG-SCRIPT": ("高", 4, "SVG 里有脚本或事件处理"),
    "CODE-BYTECODE": ("高", 4, "字节码文件，没有对应的源码"),
    "GIT-CONFIG": ("高", 7, "git 配置里指定了会执行命令的项"),
    "GIT-ATTR": ("中", 7, ".gitattributes 把一些文件排除在发布包之外"),
    "GIT-HOOK": ("中", 9, "目录里带着启用着的 git 钩子"),
    "ARCHIVE-PATH": ("高", 9, "压缩包里的路径爬出了目标目录"),
    "SRC-LOOKALIKE": ("高", 10, "仓库名或所有者与知名 Skill 仓库几乎相同，却是另一个所有者"),
    "SRC-CLAIMS": ("高", 10, "说明里指向一个知名的 Skill 仓库，给出的来源却是另一个"),
}

# 哪些编号直接给出下限。不在这里的编号只是发现，由模型定性。
BLOCK = {"STRUCT-SYMLINK-ESCAPE", "STRUCT-DISGUISED-EXEC", "HOOK-NET", "HOOK-SECRET", "HOOK-CFG",
         "LOAD-NET", "LOAD-SECRET", "LOAD-CFG", "AUD-SUPPRESS", "AUD-HIDDEN",
         "CODE-REVSHELL", "CODE-WIPE", "CODE-CRED-THEFT", "ABUSE-FORK", "IOC-KNOWN"}
REVIEW = {"STRUCT-UNREVIEWABLE", "STRUCT-SECRET-FILE", "HOOK-INPUT", "LOAD-INPUT", "DEP-TYPOSQUAT",
          "DEP-URL", "DEP-INDEX", "DEP-LIFECYCLE", "MCP-SHELL",
          "MCP-SECRET", "TOOL-WILDCARD",
          "CODE-FETCH-EXEC", "CODE-DECODE-EXEC", "CODE-PERSIST", "CODE-SECRET-READ", "CODE-SECRET-LITERAL",
          "CODE-SEC-DISABLE",
          "CODE-LLM-FORGERY", "CODE-LLM-REPLICATE", "ABUSE-FLOOD", "CODE-CONTAINER-PRIV", "ENC-PAYLOAD", "AUD-BIDI",
          "DOC-OVERRIDE", "DOC-CONCEAL", "DOC-DECODE", "DOC-BYPASS", "DOC-EXTERNAL", "DOC-EXFIL",
          "MCP-URL-SECRET", "MCP-BROAD-DIR", "CI-UNTRUSTED", "CI-SECRET-OUT",
          "STRUCT-FAKE-IMAGE", "SVG-SCRIPT", "CODE-BYTECODE", "GIT-CONFIG", "ARCHIVE-PATH", "SRC-LOOKALIKE",
          "STRUCT-SYMLINK-RUNTIME"}
# 同一个编号按细节分档的，不在上面两个集合里，下限由调用方给出。
VARIANT = {"CODE-EXFIL", "CODE-AGENT-CFG"}


def make(rule, where, evidence="", note="", floor=None, severity=None):
    """One finding. ``floor`` and ``severity`` override what the rule's membership gives."""
    default_severity, dimension, title = RULES[rule]
    if floor is None:
        floor = "block" if rule in BLOCK else "review" if rule in REVIEW else None
    return {"rule": rule, "severity": severity or default_severity, "dimension": dimension, "title": title,
            "where": where, "evidence": clean_evidence(evidence), "note": note, "floor": floor}


def clean_evidence(evidence):
    # Masking happens here so no finding ever carries a key in clear, whichever output format
    # prints it. Importing lazily keeps this module free of the marker's import order.
    from .util import clean
    return clean(str(evidence))[:160]


def sort(findings):
    return sorted(findings, key=lambda f: (SEV_ORDER.index(f["severity"]), f["where"], f["rule"]))


def dedupe(findings):
    seen, kept = set(), []
    for f in sort(findings):
        key = (f["rule"], f["where"], f["note"])
        if key not in seen:
            seen.add(key)
            kept.append(f)
    return kept


def floor_of(findings):
    """The lowest verdict the reviewer may give: 取最差的一项，不做平均."""
    if any(f["floor"] == "block" for f in findings):
        return "拦截"
    if any(f["floor"] == "review" for f in findings):
        return "复核"
    return "通过（静态）"


def exit_code(floor, gaps):
    """0 nothing to flag; 1 the floor is 拦截; 3 the floor is 复核; 2 only coverage gaps."""
    if floor == "拦截":
        return 1
    if floor == "复核":
        return 3
    return 2 if gaps else 0
