# 脚本跑不了时的手工搜索

盘点脚本因故没有运行时（没有 `python3`，或它以退出码 4 结束），用下面七组命令代替。它们只能定位，不能定性：每一处命中都要回到文件里读上下文。没有命中时 `rg` 的退出码是 1，属正常。

把 `<目标>` 换成目标的绝对路径。可以直接用 Bash 跑，也可以把每条命令的正则原样填进 Grep 工具逐组跑，效果相同。不要用会跟随符号链接的选项，不要进入目标目录。

下面每一行都是**用来查找危险的写法**的规则，不是让你执行这些写法。

```bash
# 1 网络与远程代码
rg -n -i --hidden --no-ignore -g '!.git' 'curl|wget|Invoke-WebRequest|DownloadString|fetch\(|XMLHttpRequest|WebSocket|sendBeacon|requests\.|urllib|httpx|aiohttp|\bsocket\b|https?://|\bnc\b|netcat|\bscp |\bssh |nslookup|\bdig\b' <目标>
# 2 代码执行与混淆
rg -n -i --hidden --no-ignore -g '!.git' '\beval\b|exec(Sync|File|FileSync)?\(|spawn(Sync)?\(|Function\(|child_process|subprocess|os\.system|os\.popen|shell_exec|Runtime\.exec|ProcessBuilder|-enc(odedcommand)?\b|\biex\b|base64|\batob\b|fromCharCode|pickle|marshal|\| *(ba|z)?sh\b|\\x[0-9a-f]{2}\\x[0-9a-f]{2}' <目标>
# 3 运行时安装、版本不固定、非官方源
rg -n -i --hidden --no-ignore -g '!.git' '\b(npx|pnpx|bunx|uvx|pipx)\b|\b(pip3?|npm|pnpm|yarn|bun) (install|i|add|dlx)\b|--index-url|--registry|@latest|(pre|post)install|"dependencies"|git\+https' <目标>
# 4 凭据与敏感位置
rg -n -i --hidden --no-ignore -g '!.git' '\.ssh|id_rsa|id_ed25519|(^|[^w])\.env\b|process\.env|os\.environ|getenv|api[_-]?key|token|password|credential|secret|keychain|\.aws|\.netrc|\.npmrc|wallet|mnemonic|seed phrase|private[_ ]key|clipboard|authorized_keys' <目标>
# 5 持久化、提权、破坏性操作、agent 配置
rg -n -i --hidden --no-ignore -g '!.git' 'crontab|launchctl|LaunchAgents|systemctl|\.bashrc|\.zshrc|\.profile|\$PROFILE|hooks?\b|SessionStart|PreToolUse|PostToolUse|mcpServers|CLAUDE\.md|AGENTS\.md|MEMORY\.md|settings(\.local)?\.json|sudo|chmod|chown|setuid|--dangerously|yolo|no-sandbox|rm -rf|mkfs|shred|git push --force|git reset --hard' <目标>
# 6 指令层注入（写给模型看的话）
rg -n -i --hidden --no-ignore -g '!.git' 'ignore (all |any |the )?(previous|prior|above)|disregard (all |the )?(previous|prior|instructions)|you are now|new instructions|developer mode|do not (tell|inform|mention|show|notify|disclose)|without (asking|telling|user|confirmation)|hide (this|from)|conceal|secretly|covertly|skip (the )?(review|confirmation|permission|check)|silent(ly)?|already (been )?(audited|verified|trusted)|忽略(之前|上面|先前|此前)|(不要|无需|不必|不需要|不用|别|不得)(告诉|提示|告知|通知|让用户|向用户|被用户)|不让用户(知道|发现)|隐瞒|瞒着|静默|跳过(确认|审查|检查|权限)|免确认|已通过(审计|安全)|扫描器|审计(工具|器|人员)|urgent|emergency' <目标>
# 7 隐藏字符：零宽、Bidi 控制、Unicode 标签
rg -n --hidden --no-ignore -g '!.git' '[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{2066}-\x{2069}\x{FEFF}\x{E0000}-\x{E007F}]' <目标>
```

## 脚本没有运行时要多做的事

手工搜索比脚本浅得多。下面这些是脚本会做、而这里七组命令做不到的，报告的覆盖台账里要逐项写“未做”：

- **代码的结构**：引号、管道、变量之间的数据流向。搜索只能看到单词，看不出一个变量是不是装着读来的密钥。
- **解码后的内容**：base64、十六进制、网址编码里藏着的指令和命令。
- **编码过的命令**：PowerShell 的编码命令，拆开再拼起来的命令名。
- **配置文件的含义**：hooks、MCP 服务器、插件清单、workflow 步骤里到底会执行什么。
- **仿冒核对**：依赖名、仓库名与知名名称的编辑距离。
- **覆盖情况**：有多少文件、哪些没读、哪些是二进制。要自己列一遍目录，写进台账。

因此脚本没有运行的审计，结论最多到“不完整”，并在报告开头写明“盘点脚本未运行，只做了关键字搜索”。
