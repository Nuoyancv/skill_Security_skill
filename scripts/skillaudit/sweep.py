"""巡检：把这台机器上装着的 Skill 和插件列出来，交给同一次盘点。

只认目录结构，不读任何 agent 的运行状态。列出来的是：
- 各个 agent 的用户级 skills 目录里的一级子目录；
- 项目级的 skills 目录里的一级子目录（项目目录由调用方给出，默认是当前目录）；
- Claude Code 的插件：缓存里“市场 / 插件 / 版本”三层下的每一个版本目录，以及 plugins 目录下
  直接带着清单、hook、MCP 配置或 skills 的子目录。
"""
import json
import os

USER_DIRS = (".claude/skills", ".codex/skills", ".agents/skills", ".cursor/skills", ".gemini/skills", ".windsurf/skills",
             ".continue/skills", ".config/opencode/skills", ".copilot/skills", ".kimi/skills", ".qwen/skills")
PROJECT_DIRS = (".claude/skills", ".agents/skills", ".cursor/skills")
PLUGIN_MARKS = (".claude-plugin/plugin.json", "hooks/hooks.json", ".mcp.json", "skills")
REGISTRY = ".claude/plugins/installed_plugins.json"


def _folders(path):
    try:
        return sorted(os.path.join(path, name) for name in os.listdir(path) if os.path.isdir(os.path.join(path, name)))
    except OSError:
        return []


def targets(home, project):
    """Real paths of every directory that holds an installed skill or plugin. Duplicates are removed."""
    found = [p for rel in USER_DIRS for p in _folders(os.path.join(home, rel))]
    found += [p for rel in PROJECT_DIRS for p in _folders(os.path.join(project, rel))]
    plugins = os.path.join(home, ".claude", "plugins")
    cache = os.path.join(plugins, "cache")
    for marketplace in _folders(cache):
        for plugin in _folders(marketplace):
            found += _folders(plugin)
    for child in _folders(plugins):
        if child != cache and any(os.path.exists(os.path.join(child, mark)) for mark in PLUGIN_MARKS):
            found.append(child)
    seen, unique = set(), []
    for path in found:
        real = os.path.realpath(path)
        if real not in seen:
            seen.add(real)
            unique.append(real)
    return unique


def registry(home):
    """{real path of an install: the name it was installed under}, from the record Claude Code keeps."""
    try:
        with open(os.path.join(home, REGISTRY), "r", encoding="utf-8") as f:
            plugins = json.load(f).get("plugins") or {}
    except (OSError, ValueError, AttributeError):
        return {}
    known = {}
    for name, installs in plugins.items() if isinstance(plugins, dict) else []:
        for install in installs if isinstance(installs, list) else []:
            if isinstance(install, dict) and install.get("installPath"):
                known[os.path.realpath(install["installPath"])] = name
    return known
