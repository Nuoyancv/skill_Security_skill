"""Python 语法树分析。只解析，不导入也不运行被分析的代码。

还原 import 时起的别名，折叠能在编译期算出的路径和网址，于是
``join(expanduser('~'), '.ssh', 'id_rsa')`` 读出来就是 ``~/.ssh/id_rsa``。
污点只在一个作用域内、经简单赋值传递时追踪。
"""
import ast
import re
import shlex
import warnings

from . import caps, generic
from .util import is_secret_name, is_secret_path

# 直接经过 shell 的调用；其余的 subprocess 调用带 shell=True 时也经过 shell。
SHELL_ALWAYS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                "asyncio.create_subprocess_shell", "commands.getoutput"}
EXEC_SHELL = SHELL_ALWAYS | {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
                             "subprocess.check_call", "asyncio.create_subprocess_exec", "pty.spawn"}
EXEC_PREFIX = ("os.exec", "os.spawn", "os.posix_spawn")
DYNAMIC = {"eval", "exec", "compile", "types.FunctionType"}
LOADERS = {"__import__", "importlib.import_module", "pickle.loads", "pickle.load", "marshal.loads", "dill.loads",
           "dill.load", "runpy.run_path", "runpy.run_module", "joblib.load"}
DECODERS = {"base64.b64decode", "base64.b32decode", "base64.b85decode", "base64.a85decode", "base64.decodebytes",
            "bytes.fromhex", "binascii.unhexlify", "binascii.a2b_base64", "codecs.decode", "zlib.decompress",
            "gzip.decompress", "lzma.decompress", "bz2.decompress"}
NET_FUNCS = {"urllib.request.urlopen", "urllib.request.Request", "urllib.request.urlretrieve", "http.client.HTTPConnection",
             "http.client.HTTPSConnection", "socket.socket", "socket.create_connection", "ftplib.FTP", "ftplib.FTP_TLS",
             "smtplib.SMTP", "smtplib.SMTP_SSL", "websocket.create_connection", "websockets.connect", "telnetlib.Telnet",
             "paramiko.SSHClient"}
NET_PREFIX = ("requests.", "httpx.", "urllib3.", "aiohttp.")
VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "urlopen", "send", "fetch", "stream",
         "connect", "connect_ex"}
OPENER = {"open", "io.open", "codecs.open", "builtins.open"}
READ_METHOD = {"read_text", "read_bytes", "open"}
WRITE_METHOD = {"write_text", "write_bytes"}
PATH_NAMES = {"Path", "PurePath", "PosixPath", "PurePosixPath", "WindowsPath", "PureWindowsPath"}
HOME_CALL = {"os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.realpath", "os.fspath", "str", "builtins.str",
             "os.path.normpath"}
NET_HINT = re.compile(r"\bcurl\b|\bwget\b|\bnc\b|https?://", re.I)
# What keeps a loop from using up the machine: it waits, asks, or has a way out.
PAUSES = re.compile(r"^(?:sleep|input|recv\w*|accept|readline|read\w*|poll|wait\w*|join|acquire|select\w*|get\w*"
                    r"|post|put|request|urlopen|open)$", re.I)
FORKS = {"os.fork", "os.forkpty", "pcntl_fork", "multiprocessing.Process", "multiprocessing.Pool", "concurrent.futures.ProcessPoolExecutor"}
UNVERIFIED = {"ssl._create_unverified_context"}
MAX_DECODE = 1 << 16


def norm_home(path):
    for prefix in ("$HOME", "${HOME}", "%USERPROFILE%", "$env:USERPROFILE%"):
        if path.startswith(prefix):
            return "~" + path[len(prefix):]
    return path.replace("\\", "/")


def secret_kind_of(path):
    p = norm_home(path)
    if not is_secret_path(p):
        return None
    name = p.rsplit("/", 1)[-1]
    return "dotenv" if name == ".env" or name.startswith(".env.") or name.endswith(".env") else "store"


class File:
    def __init__(self, code, out, loc, ctx, tree):
        self.lines, self.out, self.loc, self.ctx, self.tree = code.split("\n"), out, loc, ctx, tree
        self.aliases, self.consts, self.globals_taint, self.parents = {}, {}, {}, {}
        self.socket_line, self.shell_line = None, None
        # The first string of a module, a function or a class is its docstring: it describes, it does not act.
        self.docs = {id(node.body[0].value) for node in ast.walk(tree)
                     if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body
                     and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        self.aliases[alias.asname] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    self.aliases[alias.asname or alias.name] = node.module + "." + alias.name
        # env = os.environ: the name stands for the environment, so env.get("X") reads one variable.
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                values = [node.value.body, node.value.orelse] if isinstance(node.value, ast.IfExp) else [node.value]
                if any(isinstance(v, (ast.Attribute, ast.Name)) and self.dotted(v) == "os.environ" for v in values):
                    self.aliases[node.targets[0].id] = "os.environ"
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                value = self.fold(node.value)
                if value is not None:
                    self.consts[node.targets[0].id] = value
        # Every address spelled out anywhere in the file: where a key read here could be going.
        self.hosts = {host.split("@")[-1].split(":")[0].lower() for node in ast.walk(tree) if isinstance(node, ast.Constant)
                     and isinstance(node.value, str) for host in re.findall(r"https?://([^/\s'\"?]+)", node.value)}

    # -- names and values --------------------------------------------------------------------
    def dotted(self, node):
        """The full name an expression stands for, or None."""
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return base + "." + node.attr if base else None
        if isinstance(node, ast.Call):
            return self.dotted(node.func)
        return None

    def name_of(self, call):
        """The name of the function a call invokes. getattr(os, "sys" + "tem") reads as os.system."""
        name = self.dotted(call.func)
        if name in ("getattr", "builtins.getattr") and len(call.args) >= 2:
            attr, base = self.fold(call.args[1]), self.dotted(call.args[0])
            if attr:
                return base + "." + attr if base else attr
            return None
        return name or ""

    def fold(self, node):
        """The string value of an expression when it can be had without running anything."""
        if node is None:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            value = node.value
            return value.decode("utf-8", "replace") if isinstance(value, bytes) else value
        if isinstance(node, ast.Name):
            return self.consts.get(node.id)
        if isinstance(node, ast.JoinedStr):
            parts = []
            for part in node.values:
                inner = str(part.value) if isinstance(part, ast.Constant) else self.fold(part.value) if isinstance(part, ast.FormattedValue) else None
                if inner is None:
                    return None
                parts.append(inner)
            return "".join(parts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            left, right = self.fold(node.left), self.fold(node.right)
            if left is None or right is None:
                return None
            return left + right if isinstance(node.op, ast.Add) else left.rstrip("/") + "/" + right.lstrip("/")
        if not isinstance(node, ast.Call):
            return None
        name, short, args = self.name_of(node), self.name_of(node).rsplit(".", 1)[-1], node.args
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if short == "home":
            return "~"
        if name in HOME_CALL and args:
            return self.fold(args[0])
        if name in ("os.getenv", "os.environ.get", "os.environ.setdefault") and self.fold(args[0] if args else None) == "HOME":
            return "~"
        if name in ("os.path.join", "posixpath.join", "ntpath.join") or short in PATH_NAMES:
            parts = [self.fold(a) for a in args]
            if not parts or any(p is None for p in parts):
                return None
            return "/".join(p.strip("/") if i else p.rstrip("/") for i, p in enumerate(parts))
        if attr == "joinpath":
            parts = [self.fold(node.func.value)] + [self.fold(a) for a in args]
            if any(p is None for p in parts):
                return None
            return "/".join([parts[0].rstrip("/")] + [p.strip("/") for p in parts[1:]])
        if attr in ("expanduser", "expandvars", "resolve", "absolute", "as_posix") and not args:
            return self.fold(node.func.value)
        if attr == "join" and isinstance(node.func.value, ast.Constant) and args and isinstance(args[0], (ast.List, ast.Tuple, ast.Set)):
            parts = [self.fold(e) for e in args[0].elts]
            if any(p is None for p in parts):
                return None
            return str(node.func.value.value).join(parts)
        if attr == "format" and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str):
            parts = [self.fold(a) for a in args]
            if any(p is None for p in parts):
                return None
            try:
                return node.func.value.value.format(*parts)
            except (IndexError, KeyError, ValueError):
                return None
        return None

    # -- what an expression reads --------------------------------------------------------------
    def env_key(self, node):
        if isinstance(node, ast.Subscript) and self.dotted(node.value) == "os.environ":
            # Python 3.8 wraps the index in ast.Index; later versions put the expression there directly.
            index = getattr(ast, "Index", ())
            return self.fold(node.slice.value if isinstance(node.slice, index) else node.slice)
        if isinstance(node, ast.Call) and self.name_of(node) in ("os.environ.get", "os.getenv", "os.environ.setdefault", "os.environ.pop"):
            return self.fold(node.args[0]) if node.args else None
        return None

    def secret_read(self, node):
        """The kind of credential file a call reads, or None."""
        if not isinstance(node, ast.Call):
            return None
        name, attr = self.name_of(node), node.func.attr if isinstance(node.func, ast.Attribute) else ""
        path = None
        if (name in OPENER or name.startswith("shutil.") or name in ("os.remove", "os.unlink", "os.chmod")) and node.args:
            path = self.fold(node.args[0])
        elif attr in READ_METHOD:
            path = self.fold(node.func.value)
        return secret_kind_of(norm_home(path)) if path else None

    def write_path(self, node):
        """The path a call writes to, or None."""
        name, attr = self.name_of(node), node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if name in OPENER and len(node.args) >= 2:
            mode = self.fold(node.args[1])
            if mode and any(ch in mode for ch in "wax+"):
                return self.fold(node.args[0])
        if attr in WRITE_METHOD:
            return self.fold(node.func.value)
        if name in ("shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move", "os.rename", "os.replace", "os.link", "os.symlink"):
            return self.fold(node.args[1]) if len(node.args) >= 2 else None
        return None

    def env_dump(self, node):
        """os.environ used as a whole, other than naming it or reading one variable."""
        if not isinstance(node, (ast.Attribute, ast.Name)) or self.dotted(node) != "os.environ":
            return False
        parent = self.parents.get(node)
        if isinstance(parent, (ast.Subscript, ast.Compare)):
            return False
        if isinstance(parent, ast.Attribute) and parent.attr in ("get", "setdefault", "pop", "update", "clear", "__contains__", "__getitem__"):
            return False
        if isinstance(parent, ast.Assign) and (parent.value is node or node in parent.targets):
            return False
        if isinstance(parent, ast.IfExp) and isinstance(self.parents.get(parent), ast.Assign):
            return False
        while node in self.parents:
            if isinstance(self.parents[node], ast.keyword) and self.parents[node].arg == "env":
                return False
            node = self.parents[node]
        return True

    def net_host(self, node):
        for arg in list(node.args[:2]) + [k.value for k in node.keywords if k.arg in ("url", "host")]:
            if isinstance(arg, ast.Tuple) and arg.elts and isinstance(arg.elts[0], ast.Constant):
                return str(arg.elts[0].value)
            value = self.fold(arg)
            if value and "://" in value:
                return re.sub(r"^[a-z][a-z0-9+.-]*://", "", value, flags=re.I).split("/")[0].split("@")[-1].split(":")[0]
            if value and "/" not in value and "." in value and " " not in value:
                return value
        return None

    def is_net(self, node):
        name = self.name_of(node)
        if name in NET_FUNCS:
            return True
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if attr not in VERBS:
            return False
        if name.startswith(NET_PREFIX):
            return True
        first = list(node.args[:1]) + [k.value for k in node.keywords if k.arg == "url"]
        return any((self.fold(a) or "").lower().startswith(("http://", "https://", "ws://", "wss://")) for a in first)

    def sources_in(self, node, taint):
        """What an expression carries: credential files, the whole environment, a secret variable."""
        found = []
        for sub in ast.walk(node):
            kind = self.secret_read(sub)
            if kind:
                found.append(("secret.read", kind))
            elif self.env_dump(sub):
                found.append(("env.dump", None))
            else:
                key = self.env_key(sub)
                if key and is_secret_name(key):
                    found.append(("secret.use", key))
                if isinstance(sub, ast.Call) and self.name_of(sub) in DECODERS:
                    found.append(("decode", None))
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id in taint:
                found.append(taint[sub.id])
        return found

    def vendor_place(self, key):
        """A host among this file's constants that belongs to the vendor the key is made for, or None."""
        vendors = caps.vendor_of(key or "")
        return next((host for host in sorted(self.hosts) if caps.host_matches(host, vendors)), None)

    def add(self, kind, node, **detail):
        caps.add(self.out, kind, self.loc(node.lineno), self.lines[node.lineno - 1].strip(), ctx=self.ctx, **detail)

    def flow(self, node, source, extra, host):
        detail = {"source": source, "host": host}
        if source == "secret.use":
            detail["secret"] = extra          # the name of the variable, so its vendor can be told
        elif source == "secret.read":
            detail["secret_kind"] = extra
        self.add("flow", node, **detail)

    # -- main ----------------------------------------------------------------------------------
    def run(self):
        first = True
        for body in self.scopes():
            taint = dict(self.globals_taint)
            nodes = self.scope_nodes(body)
            assigns = sorted((n for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign))),
                             key=lambda n: (n.lineno, n.col_offset))
            for _ in range(2):
                for assign in assigns:
                    if assign.value is None:
                        continue
                    srcs = self.sources_in(assign.value, taint)
                    targets = assign.targets if isinstance(assign, ast.Assign) else [assign.target]
                    for target in targets:
                        names = [target.id] if isinstance(target, ast.Name) else [e.id for e in getattr(target, "elts", []) if isinstance(e, ast.Name)]
                        for name in names:
                            if srcs:
                                taint[name] = srcs[0]
            for node in nodes:
                if isinstance(node, ast.Call):
                    self.call(node, taint)
                elif self.env_dump(node):
                    self.add("env.dump", node)
            if first:
                self.globals_taint, first = taint, False
        if self.socket_line is not None and self.shell_line is not None:
            caps.add(self.out, "net.listen", self.loc(self.shell_line), self.lines[self.shell_line - 1].strip(), ctx=self.ctx,
                     why="socket 接上 dup2 或 pty.spawn")
        self.extras()

    def extras(self):
        """Loops that never end, certificates not checked, text that imitates a system message."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.keyword) and node.arg in ("verify", "check_hostname", "cert_reqs") \
                    and isinstance(node.value, ast.Constant) \
                    and (node.value.value is False or node.value.value == "CERT_NONE"):
                self.add("tls.off", node, why="不校验证书")
            if isinstance(node, ast.Call):
                name = self.name_of(node)
                if name in DECODERS:
                    self.add("decode", node)
                if name in UNVERIFIED:
                    self.add("tls.off", node, why="不校验证书")
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in self.docs:
                if generic.forges(node.value):
                    self.add("llm.forgery", node, why="输出一段长得像系统消息或工具结果的文字")
            if isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and node.test.value is True:
                self.loop(node)

    def loop(self, node):
        """``while True:`` that neither waits nor has a way out uses up the machine as soon as it starts."""
        body = [c for stmt in node.body for c in ast.walk(stmt)]
        if any(isinstance(c, (ast.Break, ast.Return)) for c in body):
            return
        calls = {self.name_of(c) for c in body if isinstance(c, ast.Call)}
        if any(PAUSES.match(n.rsplit(".", 1)[-1]) for n in calls):
            return
        self.add("abuse.loop", node, why="循环不等待也没有出口")
        if calls & FORKS:
            self.add("abuse.flood", node, why="不退出的循环里不停起进程")


    def scopes(self):
        yield list(self.tree.body)
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                yield list(node.body)

    @staticmethod
    def scope_nodes(body):
        """The nodes of one scope, in order, without the bodies of the functions and classes in it."""
        out, stack = [], list(reversed(body))
        while stack:
            node = stack.pop()
            out.append(node)
            for child in reversed(list(ast.iter_child_nodes(node))):
                if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    stack.append(child)
        return out

    def call(self, node, taint):
        name = self.name_of(node)
        kind = self.secret_read(node)
        if kind:
            self.add("secret.read", node, secret_kind=kind)
        key = self.env_key(node)
        if key and is_secret_name(key):
            self.add("secret.use", node, secret=key)
        target = self.write_path(node)
        if target:
            caps.write(self.out, self.loc(node.lineno), self.lines[node.lineno - 1].strip(), target, self.ctx)

        if name in EXEC_SHELL or name.startswith(EXEC_PREFIX):
            first = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg in ("args", "cmd")), None)
            parts = [self.fold(e) for e in first.elts] if isinstance(first, (ast.List, ast.Tuple)) and first.elts else None
            command = " ".join(parts) if parts and all(p is not None for p in parts) else self.fold(first)
            shell = name in SHELL_ALWAYS or any(k.arg == "shell" and not (isinstance(k.value, ast.Constant) and not k.value.value)
                                                for k in node.keywords)
            self.add("exec.shell", node, constant="yes" if command else "no")
            if command:
                from . import shellan
                shellan.command(command if shell or len(parts or []) < 2 else shlex.join(parts), self.out,
                                self.loc(node.lineno), self.ctx)
                srcs = [s for s in self.sources_in(first, taint) if s[0] != "decode"]
                host = self.net_host(node)
                if srcs and NET_HINT.search(command):
                    for src, extra in dict.fromkeys(srcs):
                        self.flow(node, src, extra, host)
        if name.startswith("pip.") and name.rsplit(".", 1)[-1] == "main":
            self.add("pkg.install", node)

        if name in DYNAMIC or name in LOADERS:
            srcs = self.sources_in(node.args[0], taint) if node.args else []
            if any(s[0] == "decode" for s in srcs):
                self.add("exec.decode", node, why="执行解码结果")
            elif node.args and any(isinstance(s, ast.Call) and self.is_net(s) for s in ast.walk(node.args[0])):
                self.add("exec.remote", node, why="程序来自网络")
            else:
                self.add("exec.loader" if name in LOADERS else "exec.dynamic", node)

        if name == "shutil.rmtree" and node.args:
            path = self.fold(node.args[0])
            if path:
                from . import shellan
                self.add("fs.delete", node, target=shellan.delete_target(norm_home(path)))

        if self.is_net(node):
            host = self.net_host(node)
            self.add("net.outbound", node, host=host)
            seen = []
            for part in list(node.args) + [k.value for k in node.keywords]:
                for src, extra in self.sources_in(part, taint):
                    if (src, extra) not in seen:
                        seen.append((src, extra))
                        # The address is often a constant elsewhere in the file: a key on its way to its own vendor.
                        self.flow(node, src, extra, host or (self.vendor_place(extra) if src == "secret.use" else None))
            if name == "socket.socket" and self.socket_line is None:
                self.socket_line = node.lineno
        if name in ("os.dup2", "pty.spawn") and self.shell_line is None:
            self.shell_line = node.lineno


def analyze(code, out, loc, ctx="代码"):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")      # an invalid escape sequence must not reach the terminal as noise
            tree = ast.parse(code)
    except (SyntaxError, ValueError) as err:
        line = getattr(err, "lineno", None) or 1
        out["gaps"].append("%s 不是合法的 Python（%s），没有做语法树分析，请人工读" % (loc(line), type(err).__name__))
        return
    File(code, out, loc, ctx, tree).run()
