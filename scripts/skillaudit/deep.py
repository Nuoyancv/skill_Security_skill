"""深度分析的入口：按语言把文件分给各个分析器。

每个分析器只读文本，往 ``out["caps"]`` 里加能力，自己不下结论。
一个分析器在某个文件上出错时，这个文件记为没有做完深度分析并进覆盖缺口：
一次异常不能变成一个结论，也不能悄悄放过去。
"""
import io
import os
import re
import tokenize

from . import generic, shellan

SHELL_EXT = {".sh", ".bash", ".zsh", ".ksh"}
SHELL_SHEBANG = re.compile(r"^#!\s*\S*(?:ba|z|da|k)?sh\b")
EXAMPLE = re.compile(r"(?:^|[/_.-])(?:examples?|demos?|samples?|fixtures?)(?:[/_.-]|$)", re.I)
FAULTS = (RecursionError, ValueError, IndexError, KeyError, AttributeError, TypeError, re.error)


def context(path, is_test):
    """代码、测试还是示例。被提到的同样一句话不按被执行的算。"""
    if is_test:
        return "测试"
    return "示例" if EXAMPLE.search(path) else "代码"


def run(lang, code, loc, out, ctx="代码"):
    """Analyse ``code`` in language ``lang``. ``loc(line)`` gives the place of a line of it."""
    if lang == "python":
        from . import pyast
        pyast.analyze(code, out, loc, ctx)
    elif lang == "javascript":
        from . import jsan
        jsan.analyze(code, out, loc, ctx)
    elif lang == "powershell":
        from . import psan
        psan.analyze(code, out, loc, ctx)
    else:
        from . import othlang
        othlang.analyze(lang, code, out, loc, ctx)


def embedded(lang, code, path, first, out, ctx="代码"):
    """Code that lives inside something else: a program on a command line, a fenced block in a
    document, the body of a here-document. ``path`` is the file holding it and ``first`` the line
    the code starts on, so that findings carry the line of the real file."""
    def loc(n):
        # A command taken from a configuration file has no line of its own to point at.
        return "%s:%d" % (path, first + n - 1) if isinstance(first, int) else "%s 第 %d 行" % (path, n)

    try:
        if lang == "shell":
            shellan.block(code, out, path, first, ctx)     # names each line of a block by its real line
        else:
            run(lang, code, loc, out, ctx)
    except FAULTS as err:
        out["gaps"].append("%s 里的一段 %s 代码没有做完深度分析（%s），请人工读" % (loc(1), lang, type(err).__name__))


def blanked(lang, code):
    """(number, text) per line with every string blanked out, for the languages whose strings are
    read elsewhere: an example written in a docstring is not a command. Empty when it cannot be done."""
    if lang == "javascript":
        from . import jsan
        return list(enumerate(jsan.strip(code)[0].split("\n"), 1))
    if lang != "python":
        return []
    lines = [list(line) for line in code.split("\n")]
    try:
        for tok in tokenize.generate_tokens(io.StringIO(code).readline):
            if tok.type != tokenize.STRING:
                continue
            (r1, c1), (r2, c2) = tok.start, tok.end
            for r in range(r1, min(r2, len(lines)) + 1):
                a, b = c1 if r == r1 else 0, c2 if r == r2 else len(lines[r - 1])
                lines[r - 1][a:b] = " " * max(0, min(b, len(lines[r - 1])) - min(a, len(lines[r - 1])))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return []
    return [(n, "".join(chars)) for n, chars in enumerate(lines, 1)]


def file(rec, out, is_test):
    """Analyse one text file while it is in memory, by the language its name declares."""
    ext, base = rec["ext"].lower(), os.path.basename(rec["path"]).lower()
    first = rec["text"][:120]
    lang = None
    if ext in SHELL_EXT or (not ext and SHELL_SHEBANG.match(first)):
        lang = "shell"
    elif ext in (".py", ".pyw"):
        lang = "python"
    elif ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
        lang = "javascript"
    elif ext in (".ps1", ".psm1", ".psd1"):
        lang = "powershell"
    elif ext in (".rb", ".rake", ".gemspec"):
        lang = "ruby"
    elif base.startswith("dockerfile"):
        lang = "docker"
    elif base == "gemfile":
        lang = "gemfile"
    elif base == "makefile":
        lang = "makefile"
    if lang is None or rec.get("skipped"):
        return
    at = context(rec["path"], is_test)

    def loc(n):
        return "%s:%d" % (rec["path"], n)

    try:
        if lang == "shell":
            shellan.analyze(rec, out, at)
            code_lines = list(enumerate(rec["text"].split("\n"), 1))
        else:
            run(lang, rec["text"], loc, out, at)
            code_lines = blanked(lang, rec["text"])
        if code_lines:
            generic.signs(code_lines, loc, out, at)
            if lang in ("javascript", "powershell"):
                generic.loops(code_lines, loc, out, at)
    except FAULTS as err:
        out["gaps"].append("%s 没有做完深度分析（%s），请人工读" % (rec["path"], type(err).__name__))
