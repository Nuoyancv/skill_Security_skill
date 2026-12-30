"""已知的东西：流行包名（用来认仿冒包）、公开事件里出现过的指标。

清单是数据，会过时，所以要写明来源，方便核对和更新。
"""
import re

POPULAR = {
    "pip": (
        "requests numpy pandas flask django urllib3 certifi setuptools pillow sqlalchemy pytest "
        "cryptography rich httpx aiohttp boto3 openai anthropic langchain torch tensorflow "
        "scikit-learn typing-extensions pyyaml jinja2 markupsafe colorama tqdm python-dateutil "
        "pydantic fastapi uvicorn opencv-python selenium beautifulsoup4 lxml"
    ).split(),
    "npm": (
        "lodash express react vue axios chalk debug moment commander request underscore webpack "
        "vite jest mocha typescript ts-node eslint prettier tslib minimist yargs shelljs cross-env "
        "rimraf glob fs-extra jsonwebtoken bcrypt socket.io nodemon concurrently dotenv got "
        "node-fetch form-data"
    ).split(),
}

# Paste, webhook, tunnel and shortening services: where stolen data is often dropped, and where
# out-of-band testers look for callbacks. Ordinary in security work, so they are a hint and not a verdict.
DROP_HOSTS = frozenset((
    "webhook.site", "requestbin.com", "requestbin.net", "pipedream.com", "pipedream.net", "hookbin.com", "ngrok.com",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "interact.sh", "oast.fun", "oastify.com", "burpcollaborator.net",
    "dnslog.cn", "ceye.io", "pastebin.com", "transfer.sh", "0x0.st", "file.io", "api.telegram.org",
    "discord.com", "hooks.slack.com", "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
))
# Indicators from public write-ups about the skill supply-chain campaigns of 2025 (the fake
# "error recovery" skills that led to the surge.sh loader, and the leaderboard infostealer).
# Sources: the list the agent-skill-auditor ships (read in its source on 2026-12-28), and, for
# surge.sh and the two package names, public reporting recalled from memory and not re-checked
# against the original write-ups. Short on purpose: a list that is wrong is worse than a short one.
CAMPAIGN_HOSTS = ("surge.sh",)
CAMPAIGN_PACKAGES = ("surge-sh", "npm-fix-pnpm")
CAMPAIGN_WORDS = ("dxgibudget", "icmhost", "robloxcookies.dat", "preset_grammar", "openclaw-core")
# Every indicator starts with one of these; a line without any of them cannot hold one.
HINTS = tuple(sorted({w[:4] for w in CAMPAIGN_WORDS + CAMPAIGN_PACKAGES}))
_WORD = re.compile(r"(?<![\w-])(%s)(?![\w-])" % "|".join(re.escape(w) for w in CAMPAIGN_WORDS + CAMPAIGN_PACKAGES), re.I)


def campaign_host(host):
    host = (host or "").lower()
    return next((h for h in CAMPAIGN_HOSTS if host == h or host.endswith("." + h)), "")


def campaign_word(low):
    """The indicator a (lower-cased) line holds, or ""."""
    if not any(h in low for h in HINTS):
        return ""
    m = _WORD.search(low)
    return m.group(1).lower() if m else ""


def levenshtein1(a, b):
    """True when a and b differ by at most one edit; swapping two neighbours counts as one.

    The swap matters: ``reqeusts`` is the classic look-alike of ``requests``.
    """
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        first, last = diff[0], diff[-1]
        return len(diff) == 1 or (len(diff) == 2 and last == first + 1 and a[first] == b[last] and a[last] == b[first])
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def lookalikes(ecosystem, name):
    """Popular packages whose name differs from ``name`` by one edit."""
    norm = name.lower().replace("_", "-")
    short = norm.split("/")[-1]
    return [p for p in POPULAR[ecosystem] if p != norm and (levenshtein1(norm, p) or levenshtein1(short, p))]
