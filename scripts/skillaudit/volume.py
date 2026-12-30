"""目标的文件从哪里来。

``Volume`` 把“按相对路径取一个文件”统一成一个入口：目标是目录时从磁盘读，目标是压缩包时从
内存里读。后面的分析只认这个入口，所以同一套规则两种目标都能用。

压缩包从不解压到磁盘：条目里的路径、链接和设备文件碰不到文件系统。
"""
import hashlib
import os
import stat
import tarfile
import zipfile

MAX_TEXT = 2 << 20            # an entry up to this size is read whole and may be read as text
MAX_ENTRY = 1 << 16           # entries read at most, so an archive cannot make the scan endless
MAX_UNPACK = 256 << 20        # bytes read from all entries together, so an archive cannot exhaust memory
READABLE = (".zip", ".skill", ".jar", ".whl", ".egg", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
OVER_BUDGET = "压缩包解压的总量超过 %d MB 的预算，这个条目没有读" % (MAX_UNPACK >> 20)


class Volume:
    def __init__(self, root, entries=None, kind="directory"):
        self.root, self.entries, self.kind = root, entries, kind

    def read(self, rel, limit=None):
        """The bytes of one file, or None when it cannot be read."""
        if self.entries is not None:
            data = self.entry(rel)
            return data[:limit] if data is not None and limit else data
        try:
            with open(os.path.join(self.root, rel), "rb") as f:
                return f.read(limit) if limit else f.read()
        except OSError:
            return None

    def text(self, rel, limit=None):
        data = self.read(rel, limit)
        return None if data is None else data.decode("utf-8", errors="replace")

    def entry(self, rel):
        item = self.entries.get(rel) if self.entries is not None else None
        return item.get("data") if item else None

    def names(self, prefix):
        """What a listing of the folder ``prefix`` would show: the names in it, without the folder."""
        if self.entries is not None:
            return sorted(rel[len(prefix):] for rel in self.entries if rel.startswith(prefix) and "/" not in rel[len(prefix):])
        folder = os.path.join(self.root, prefix)
        try:
            return sorted(n for n in os.listdir(folder) if not os.path.isdir(os.path.join(folder, n)))
        except OSError as err:
            raise OSError(err.errno, err.strerror or type(err).__name__) from None

    def has(self, rel):
        """Whether a file or a folder of this name is in the target."""
        if self.entries is not None:
            return any(key == rel or key.startswith(rel.rstrip("/") + "/") for key in self.entries)
        return os.path.exists(os.path.join(self.root, rel))

    def label(self):
        """What the target is called: the folder's name, or the archive's name without its extension."""
        return os.path.basename(self.root.rstrip(os.sep)) if self.entries is None \
            else os.path.basename(self.root).rsplit(".tar.", 1)[0].split(".")[0]


def _slurp(stream, left):
    """(bytes, digest, head only) of one entry: up to MAX_TEXT read whole; past that only the first
    8 KiB are kept and the rest is hashed while the budget lasts."""
    first = stream.read(MAX_TEXT + 1)
    left[0] -= len(first)         # every entry counts, small ones too: many of them would exhaust memory as well
    digest = hashlib.sha256(first)
    if len(first) <= MAX_TEXT:
        return first, digest.hexdigest(), False
    while left[0] > 0:
        chunk = stream.read(1 << 20)
        if not chunk:
            return first[:8192], digest.hexdigest(), True
        digest.update(chunk)
        left[0] -= len(chunk)
    return first[:8192], "", True          # the budget ran out: the digest would be of part only


def _item(name, size, exec_bit, kind):
    return {"name": name, "size": size, "exec": exec_bit, "kind": kind, "data": None, "digest": "",
            "link": None, "error": None}


def _zip(path, left):
    with zipfile.ZipFile(path) as zf:
        for n, info in enumerate(zf.infolist()):
            if n >= MAX_ENTRY:
                raise ValueError("条目超过 %d 个" % MAX_ENTRY)
            mode = info.external_attr >> 16
            kind = "dir" if info.is_dir() else "symlink" if stat.S_ISLNK(mode) else "file"
            item = _item(info.filename.replace("\\", "/"), info.file_size, bool(mode & 0o111), kind)
            if kind == "symlink":
                with zf.open(info) as f:
                    item["link"] = f.read(4096).decode("utf-8", "replace").strip("\0")
            elif kind == "file":
                if info.flag_bits & 0x1:
                    item["error"] = "加密的条目，读不了"
                elif left[0] <= 0:
                    item["error"] = OVER_BUDGET
                else:
                    with zf.open(info) as f:
                        item["data"], item["digest"], _ = _slurp(f, left)
            yield item


def _tar(path, left):
    try:
        tf = tarfile.open(path, "r:*", filter="data")        # the filter only matters if something were extracted
    except TypeError:                                         # Python before 3.12
        tf = tarfile.open(path, "r:*")
    with tf:
        for n, member in enumerate(tf):
            if n >= MAX_ENTRY:
                raise ValueError("条目超过 %d 个" % MAX_ENTRY)
            kind = ("dir" if member.isdir() else "symlink" if member.issym() else "hardlink" if member.islnk()
                    else "special" if member.isdev() else "file")
            item = _item(member.name.replace("\\", "/"), member.size, bool(member.mode & 0o111), kind)
            item["link"] = member.linkname or None
            if kind == "file" and left[0] <= 0:
                item["error"] = OVER_BUDGET
            elif kind == "file":
                stream = tf.extractfile(member)              # a handle on the entry; nothing is written anywhere
                if stream is None:
                    item["error"] = "读不了"
                else:
                    with stream:
                        item["data"], item["digest"], _ = _slurp(stream, left)
            yield item


def archive(path):
    """A zip or tar file as a target: a Volume whose files are the entries held in memory."""
    if not path.lower().endswith(READABLE):
        raise ValueError("只读 zip 和 tar 压缩包；其他格式请先在别处解压到一个空目录再审")
    try:
        items = list(_zip(path, [MAX_UNPACK]) if zipfile.is_zipfile(path) else _tar(path, [MAX_UNPACK]))
    except (zipfile.BadZipFile, tarfile.ReadError, EOFError, OSError) as err:
        raise ValueError(type(err).__name__) from None
    files = {item["name"]: item for item in items}
    for item in items:
        # A hard link is another name for a file that is in the archive: give it the same content.
        if item["kind"] == "hardlink" and files.get(item["link"], {}).get("kind") == "file":
            item["data"], item["digest"], item["size"] = files[item["link"]]["data"], files[item["link"]]["digest"], files[item["link"]]["size"]
            item["error"] = files[item["link"]]["error"]
    return Volume(path, {item["name"]: item for item in items if item["kind"] != "dir"}, "archive")
