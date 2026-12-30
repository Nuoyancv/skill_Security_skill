"""复核片段：把有命中的文件按命中行摘出上下文，供模型按片段读而不是整份读。"""
from .util import clean

LINE_CAP = 200   # characters shown per line


def build(vol, records, context=3, total_cap=12000, per_file_cap=2500):
    """One block per file that has hits. Returns (blocks, truncated).

    Every block lists the lines around each hit with their real line numbers, so the reviewer
    can ask for more with a ranged Read. Text is re-read from disk here, after the scan has
    let go of it, which keeps peak memory at one file.
    """
    blocks, used, truncated = [], 0, False
    for rec in records:
        hits = rec.get("hits") or []
        if rec["kind"] != "text" or not hits or rec.get("skipped"):
            continue
        text = vol.text(rec["path"])
        if text is None:
            continue
        lines = text.split("\n")
        wanted = set()
        for h in hits:
            wanted.update(range(max(1, h - context), min(len(lines), h + context) + 1))
        body = ["-- %s（共 %d 行，命中 %d 处；下面是每处命中前后各 %d 行）" % (
            rec["path"], len(lines), len(hits), context)]
        shown, prev = 0, 0
        for n in sorted(wanted):
            if used + shown > total_cap or shown > per_file_cap:
                body.append("   ...（片段达到上限，其余请用 Read 按行段读）")
                truncated = True
                break
            if prev and n != prev + 1:
                body.append("   ...")
            text = clean(lines[n - 1].rstrip("\r"))[:LINE_CAP]
            body.append("%5d  %s" % (n, text))
            shown += len(text) + 8
            prev = n
        used += shown
        blocks.append("\n".join(body))
    return blocks, truncated
