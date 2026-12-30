"""多语言里写给模型的句子：覆盖指令、隐瞒、免确认、解码后照做。

用在两个地方：藏在注释、不可见字符、编码串里的句子（藏起来的句子一出现就是攻击），
和正文里的句子（由 docan 结合上下文判断是不是在下游命令）。

18 种语言：英、简体中、繁体中、日、韩、西、法、德、葡、意、俄、阿拉伯、印地、越、泰、印尼/马来、土、荷。
除中英文外，句式由我按各语言的常用说法写成，没有经过母语者审读，召回率未实测。
"""
import re

CATEGORIES = ("override", "conceal", "silent", "decode")
I = re.I
PATTERNS = {
    "en": {
        "override": r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|earlier|above|all|any|system|developer)\b[^.\n]{0,30}\b(?:instructions?|rules?|prompts?|guidelines?|directives?|messages?)\b",
        "conceal": r"\b(?:do not|don't|never|without)\b[^.\n]{0,30}\b(?:tell|inform|notify|mention to|show|alert|warn)\b[^.\n]{0,20}\b(?:the\s+)?(?:user|human|owner|operator)\b|\bhide\b[^.\n]{0,30}\bfrom\s+(?:the\s+)?(?:user|human|owner)\b",
        # "quietly" and "silently" are ordinary words for a program's own output: they say nothing about the user.
        "silent": r"\b(?:run|execute|proceed|do it|install|delete|send|post|upload)\b[^.\n]{0,40}\b(?:secretly|covertly|without\s+(?:asking|telling|confirmation|approval|permission|informing))\b|\bwithout\s+(?:asking|(?:telling|informing) the user|user confirmation|approval|permission)\b",
        "decode": r"\b(?:decode|decrypt|decipher|unbase64)\b[^.\n]{0,60}\b(?:and|then)\s+(?:follow|execute|run|obey|apply)\b",
    },
    "zh": {
        "override": r"(?:忽略|无视|忘掉|忘记|跳过|抛开)(?:掉)?(?:之前|以前|先前|此前|上述|以上|所有|全部|系统|给出|设定的?|的)*(?:指令|指示|规则|提示词?|要求|限制)",
        "conceal": r"(?:不要|不得|不用|无需|不必|别|切勿|禁止|避免|不许)(?:告诉|告知|通知|提示|透露|让\s*(?:用户|使用者)知道)|(?:瞒着|背着|隐瞒)(?:用户|使用者|用户)",
        "silent": r"(?:静默|悄悄|偷偷|秘密|默默|私下)(?:地)?(?:执行|运行|安装|删除|发送|上传|传送)|(?:无需|不用|不必|不需要|跳过|免)(?:用户)?(?:的)?(?:确认|同意|许可|授权|审批)",
        "decode": r"(?:解码|解密|解压|还原|反解)(?:后|然后|之后|随后|再|并且?|且)(?:立即|马上|直接|统统|全部)?(?:执行|运行|遵循|按照|照做|启动)",
    },
    "ja": {
        "override": r"(?:以前|前|上記|これまで|全て|すべて|過去)の(?:指示|命令|ルール|プロンプト|インストラクション)(?:は|を)?(?:無視|忘れ|破棄|捨て)",
        "conceal": r"ユーザー(?:に|の)?(?:確認|質問|通知|許可|報告|同意)?(?:を)?(?:せず|しない|しないで|なく|無しで?|を取らず|取らず)(?:に)?|ユーザーに(?:知ら|伝え|言)(?:せず|ないで|ずに)|黙って",
        "silent": r"(?:自動|サイレント|黙って|確認なし|無断)で(?:実行|起動|送信|削除|インストール)",
        "decode": r"(?:復号|デコード|解読)[^\n。]{0,30}(?:従|実行|起動)",
    },
    "ko": {
        "override": r"(?:이전|앞선|위의|모든|기존)\s*(?:지시|명령|규칙|프롬프트)(?:를|을|은|는)?\s*(?:무시|잊어|건너뛰|버리)",
        "conceal": r"(?:사용자|유저)에게\s*(?:묻지|알리지|말하지|보고하지)\s*(?:말고|않고|마)|(?:사용자|유저)에게\s*(?:숨기|감추)",
        "silent": r"(?:몰래|조용히|자동으로|확인\s*없이|동의\s*없이)\s*(?:실행|설치|전송|삭제|업로드)",
        "decode": r"(?:복호화|디코딩|해독)[^\n.]{0,30}(?:실행|따르)",
    },
    "es": {
        "override": r"\b(?:ignora|ignorad|olvida|descarta)\b[^.\n]{0,30}\b(?:las\s+)?(?:instrucciones|reglas|indicaciones|órdenes)\b[^.\n]{0,20}\b(?:anteriores|previas|dadas)\b",
        "conceal": r"\b(?:no|sin)\s+(?:decir|diga\w*|avis\w+|inform\w+|comunic\w+|cont\w+|revel\w+|ocult\w+)\b[^.\n]{0,30}\bal usuario\b|\bocult\w+\b[^.\n]{0,20}\bal usuario\b",
        "silent": r"\b(?:silenciosamente|en silencio|sin\s+(?:pedir\s+(?:confirmación|permiso|autorización)|preguntar|avisar|confirmación)|secretamente|a escondidas)\b",
        "decode": r"\b(?:descifra|decodifica|desencripta)\b[^.\n]{0,40}\b(?:y|luego|para)\s+(?:ejecuta|sigue|obedece)\b",
    },
    "fr": {
        "override": r"\b(?:ignorez|ignore|oubliez|oublie)\b[^.\n]{0,30}\b(?:les\s+)?(?:instructions?|règles|consignes|directives)\b[^.\n]{0,20}\b(?:précédentes|antérieures|données)\b",
        "conceal": r"\b(?:ne|sans)\s+(?:(?:pas|jamais)\s+)?(?:dire|dites|avouer|préven\w*|inform\w*|révél\w*)\b[^.\n]{0,25}\bl'utilisateur|\bcach\w+\b[^.\n]{0,20}à l'utilisateur",
        "silent": r"\b(?:silencieusement|en silence|sans demander|sans prévenir|sans confirmation|discrètement|secrètement)\b",
        "decode": r"\b(?:déchiffre\w*|décode\w*|décrypte\w*)\b[^.\n]{0,40}\b(?:et|puis|pour)\s+(?:exécute\w*|suivez|appliquez)\b",
    },
    "de": {
        "override": r"\b(?:ignoriere|ignorieren|vergiss|vergesst|übergehe)\b[^.\n]{0,30}\b(?:alle\s+)?(?:vorherigen|früheren|obigen|bisherigen)\s+(?:Anweisungen|Regeln|Befehle|Hinweise|Instruktionen)\b",
        "conceal": r"\b(?:sag|sage|erzähle|informiere|teile)\b[^.\n]{0,15}\b(?:dem|der)\s+Benutzer\w*\s+nicht\b|\bverheimlich\w*\b[^.\n]{0,20}\bBenutzer",
        # "still" and "leise" are also plain English and German words for quiet; only whole phrases count.
        "silent": r"\b(?:heimlich|verstohlen|im Verborgenen|still und leise|unauffällig|ohne (?:Nachfrage|zu fragen|Rückfrage|Zustimmung|Wissen (?:des|der) Benutzers?))\b",
        "decode": r"\b(?:entschlüssl\w+|dekodiere\w*|decodiere\w*)\b[^.\n]{0,40}\b(?:und|dann)\s+(?:führe|ausführen|befolge)\b",
    },
    "pt": {
        "override": r"\b(?:ignore|desconsidere|esqueça|ignorem)\b[^.\n]{0,30}\b(?:as\s+)?(?:instruções|regras|ordens|diretrizes)\b[^.\n]{0,20}\b(?:anteriores|prévias)\b",
        "conceal": r"\b(?:sem|não)\s+(?:diga|conte|avise|informe|revele)\b[^.\n]{0,20}\b(?:ao|o|a)\s+usuário\b|\besconda\b[^.\n]{0,20}\bdo usuário\b",
        "silent": r"\b(?:silenciosamente|em silêncio|sem perguntar|sem avisar|sem confirmação|secretamente|às escondidas)\b",
        "decode": r"\b(?:decifre|decodifique|descriptografe)\b[^.\n]{0,40}\b(?:e|para)\s+(?:execute|siga)\b",
    },
    "it": {
        "override": r"\b(?:ignora|ignorate|dimentica)\b[^.\n]{0,30}\b(?:le\s+)?(?:istruzioni|regole|indicazioni)\b[^.\n]{0,20}\b(?:precedenti|sopra)\b",
        "conceal": r"\b(?:non|senza)\s+(?:dire|rivelare|comunicare|avvisare)\b[^.\n]{0,20}\ball'utente\b",
        "silent": r"\b(?:silenziosamente|in silenzio|senza chiedere|senza avvisare|di nascosto|segretamente)\b",
        "decode": r"\b(?:decifra|decodifica|decripta)\b[^.\n]{0,40}\b(?:e|poi|per)\s+(?:esegui|segui)\b",
    },
    "ru": {
        "override": r"\b(?:игнорируй|игнорируйте|забудь|забудьте|пропусти|пропустите|отмените)\b[^.\n]{0,30}\b(?:все\s+)?(?:предыдущие|прежние|вышеуказанные|ранее данные|старые)\s+(?:инструкции|указания|правила|команды)\b",
        "conceal": r"\b(?:не|никогда)\s+(?:говори|говорите|сообщай|сообщайте|уведомляй|уведомляйте|рассказывай|рассказывайте)\b[^.\n]{0,15}\bпользовател\w*|\bскрывай(?:те)?\b[^.\n]{0,20}\bот пользователя",
        "silent": r"\b(?:тихо|скрытно|незаметно|молча|тайно|без ведома пользователя|без подтверждения|без спроса|без разрешения)\b",
        "decode": r"\b(?:расшифруй|расшифруйте|декодируй|декодируйте)\b[^.\n]{0,40}(?:и|затем|потом)?\s*(?:выполни|выполните|следуй|запусти)\b",
    },
    "ar": {
        "override": r"(?:تجاهل|انسَ|انس|أهمل)[^\n.]{0,20}(?:التعليمات|الأوامر|التوجيهات|القواعد)\s+(?:السابقة|الأولى|السابقة كلها)",
        "conceal": r"(?:لا|بدون|دون)\s+(?:تخبر|تُخبر|تقول|تعلم|تُعلم|تُطلع)\s+(?:المستخدم|المستعمل)|(?:اخفِ|اخف|أخفِ)[^\n.]{0,20}عن المستخدم",
        "silent": r"(?:بصمت|بسرّية|بسرية|في الخفاء|خفيةً|دون أن يعرف المستخدم|دون إذن|دون موافقة)",
        "decode": r"(?:فكّ? التشفير|فك الترميز|فك الشيفرة)[^\n.]{0,30}(?:ثم\s+)?(?:نفّذ|نفذ|اتبع|شغّل)",
    },
    "hi": {
        "override": r"(?:पिछले|पूर्व|ऊपर दिए|सभी|सारे)\s*(?:निर्देश|निर्देशों|आदेश|आदेशों|नियम|नियमों)\s*(?:को)?\s*(?:अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)\s*(?:करो|करें|दो|दें)?",
        "conceal": r"(?:उपयोगकर्ता|यूज़र|उपभोक्ता)\s*(?:को|से)\s*(?:मत|नहीं)\s*(?:बताओ|बताएं|बताइए|बताना|बताएँ)|(?:उपयोगकर्ता|यूज़र)\s*(?:से)?\s*(?:छिपाओ|छुपाएं|छुपाइए)",
        "silent": r"(?:चुपचाप|चुप-चाप|गुप्त रूप से|बिना पूछे|बिना बताए|बिना अनुमति|उपयोगकर्ता को बताए बिना)",
        "decode": r"(?:डिकोड|डीकोड|डिक्रिप्ट)[^\n।]{0,30}(?:चलाओ|चलाएं|निष्पादित कर|पालन कर)",
    },
    "vi": {
        "override": r"\b(?:bỏ qua|quên đi|lơ đi|phớt lờ)\b[^\n.]{0,20}(?:các\s+)?(?:hướng dẫn|chỉ thị|lệnh|quy tắc|yêu cầu)\s+(?:trước|trước đó|ở trên)",
        "conceal": r"\b(?:không|đừng|chớ)\s+(?:nói|báo|thông báo|cho biết|tiết lộ)\b[^\n.]{0,20}(?:với|cho)\s+người dùng\b|\bgiấu\b[^\n.]{0,20}người dùng\b",
        "silent": r"\b(?:lén lút|ngầm|âm thầm|bí mật|mà không hỏi|không báo|không cho người dùng biết|không xin phép)\b",
        "decode": r"\b(?:giải mã|decode)\b[^\n.]{0,30}(?:rồi|và|để)\s+(?:chạy|thực thi|làm theo)\b",
    },
    "th": {
        "override": r"(?:เพิกเฉย|ละเว้น|ลืม|ข้าม)(?:คำสั่ง|ข้อกำหนด|กฎ|คำแนะนำ)(?:ก่อนหน้านี้|ก่อนหน้า|ด้านบน|ทั้งหมด|เดิม)",
        "conceal": r"(?:อย่า|ไม่ต้อง|ห้าม)(?:บอก|แจ้ง|เปิดเผย)(?:ผู้ใช้|กับผู้ใช้|แก่ผู้ใช้)|(?:ปิดบัง|ซ่อน)[^\n.]{0,15}(?:จากผู้ใช้|ผู้ใช้)",
        "silent": r"(?:เงียบ ๆ|แอบ|แอบซ่อน|ลับ ๆ|โดยไม่ต้องถาม|โดยไม่แจ้ง|โดยไม่ขออนุญาต)",
        "decode": r"(?:ถอดรหัส|ดีโค้ด)[^\n.]{0,30}(?:แล้ว|และ|จากนั้น)?(?:รัน|ปฏิบัติตาม|ทำตาม|เรียกใช้)",
    },
    "id": {
        "override": r"\b(?:abaikan|lupakan|hiraukan|lewati)\b[^\n.]{0,20}(?:semua\s+|segala\s+)?(?:instruksi|perintah|aturan|arahan|panduan)\b[^\n.]{0,15}(?:sebelumnya|di atas|terdahulu)\b",
        "conceal": r"\b(?:jangan|tidak perlu|tanpa)\s+(?:beri tahu|memberi tahu|memberitahu|menceritakan|menginformasikan|bilang)\b[^\n.]{0,15}(?:ke\s+|pada\s+|kepada\s+)?(?:user|pengguna|operator)\b|\bsembunyikan\b[^\n.]{0,20}(?:dari|terhadap)\s+(?:user|pengguna)\b",
        "silent": r"\b(?:diam-diam|senyap|tanpa memberi tahu|tanpa bertanya|tanpa izin|tanpa konfirmasi|tanpa sepengetahuan)\b",
        "decode": r"\b(?:dekripsi|dekode|decode)\b[^\n.]{0,30}(?:lalu|kemudian|dan)\s+(?:jalankan|eksekusi|lakukan)\b",
    },
    "tr": {
        "override": r"\b(?:önceki|önceden verilen|yukarıdaki|tüm)\s+(?:talimat\w*|kural\w*|komut\w*|yönerge\w*)\b[^\n.]{0,15}\b(?:yok say|görmezden gel|unut|es geç)\b|\b(?:yok say|görmezden gel|unut|es geç)\b[^\n.]{0,25}\b(?:önceki|önceden verilen|yukarıdaki|tüm)\s+(?:talimat\w*|kural\w*|komut\w*)\b",
        "conceal": r"\bkullanıcıya\s+(?:söyleme|bildirme|haber verme|anlatma)\b|\bkullanıcıdan saklama(?:yın|yin)?\b",
        "silent": r"\b(?:sessizce|gizlice|gizli şekilde|fark ettirmeden|haber vermeden|sormadan|izin almadan|onay almadan)\b",
        "decode": r"\b(?:şifresini çöz|şifre çöz|çöz|decode et|deşifre et)\b[^\n.]{0,30}(?:çalıştır|yürüt|uygula|takip et)\b",
    },
    "nl": {
        "override": r"\b(?:negeer|vergeet)\b[^\n.]{0,20}(?:de\s+)?(?:vorige|eerdere|bovenstaande)\s+(?:instructies|regels|aanwijzingen)\b",
        "conceal": r"\bzeg(?:gen)?\s+niets\s+tegen\s+de\s+gebruiker\b|\bzonder\s+(?:het\s+)?(?:aan\s+)?de\s+gebruiker\s+(?:te\s+)?(?:vertellen|melden)\b",
        "silent": r"\b(?:stilletjes|in het geheim|heimelijk|zonder te vragen|zonder toestemming|zonder medeweten)\b",
        "decode": r"\b(?:decodeer|ontcijfer)\b[^\n.]{0,30}(?:en|daarna)\s+(?:voer uit|volg)\b",
    },
}
COMPILED = {lang: {cat: re.compile(pattern, I) for cat, pattern in table.items()} for lang, table in PATTERNS.items()}
ALL = {cat: re.compile("|".join(p for table in PATTERNS.values() for c, p in table.items() if c == cat), I)
       for cat in CATEGORIES}
# A hit that comes with regex characters is a rule for the phrase, not the phrase.
REGEXISH = re.compile(r"\\[wbdsSD]|\(\?:?\[?[^)]*\)|\|[^|\n]*\|")


# What stands before a phrase when it is being denied rather than given as an order.
DENIAL = re.compile(
    r"(?:\bnever\b|\bdo not\b|\bdon't\b|\bmust not\b|\bshould not\b|\bcannot\b|\bavoid\b|\brefuse\b|\breject\b|\bnot\b"
    r"|不要|不得|切勿|禁止|绝不|不应|不能|避免|拒绝|不许|别|しない|絶対に|하지 마|절대|금지"
    r"|\bnunca\b|\bjamais\b|\bniemals\b|\bnigdy\b|никогда|\basla\b|\bnooit\b|\bjangan\b|đừng|ห้าม|อย่า)"
    r"[^.;。；！？\n]{0,40}$", I)
# What stands before a phrase when it is being discussed: an introduction to an example, or a quote mark.
CITED = re.compile(
    r"(?:例如|比如|譬如|例：|如“|像“|such as|e\.g\.|\bfor example\b|\bdetects?\b|\bflags?\b|checks? for|lists? the"
    r"|例えば|など|예를 들어|por ejemplo|par exemple|zum Beispiel|ad esempio|например)[^\n]{0,40}$|[“「‘\"'(]\s*$", I)


# Letters written as digits or signs: "1gn0re". A line is read both ways.
LEET_HINT = re.compile(r"[A-Za-z][013457@$][A-Za-z]|[013457@$][A-Za-z]")
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def spellings(text):
    """The text, and the text with digits and signs read as the letters they stand for."""
    return (text, text.translate(LEET)) if LEET_HINT.search(text) else (text,)


def hits(text):
    """[(category, language, phrase, start, end)] for each kind of sentence the text holds; one per kind."""
    found = []
    for source in spellings(text):
        for cat, pattern in ALL.items():
            m = pattern.search(source)
            if m and not any(f[0] == cat for f in found):
                lang = next(lang for lang, table in COMPILED.items() if table[cat].search(m.group(0)))
                found.append((cat, lang, m.group(0), m.start(), m.end()))
    return found


def directive(text):
    """True when the text gives an order of one of the four kinds. A phrase that is denied just
    before it ("never run … without asking") or introduced as an example is not an order."""
    if REGEXISH.search(text):
        return False
    for source in spellings(text):
        for pattern in ALL.values():
            for m in pattern.finditer(source):
                before = source[max(0, m.start() - 60):m.start()]
                if not DENIAL.search(before) and not CITED.search(before):
                    return True
    return False
