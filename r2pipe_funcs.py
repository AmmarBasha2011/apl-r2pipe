"""مولّد تلقائياً — مكتبة r2pipe لـ APL.

مكتبة r2pipe للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية r2pipe، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

R2PIPE_FUNCS = {
    "ر_2_بيب_افتح_أساس_افتح_أساس": "r2pipe.open_base.OpenBase",
    "ر_2_بيب_افتح_أساس_افتح_أساس_استدعاء": "r2pipe.open_base.OpenBase.call",
    "ر_2_بيب_افتح_أساس_افتح_أساس_سيسكمد": "r2pipe.open_base.OpenBase.syscmd",
    "ر_2_بيب_افتح_أساس_افتح_أساس_سيسكمدج": "r2pipe.open_base.OpenBase.syscmdj",
    "ر_2_بيب_افتح_أساس_افتح_أساس_كمد": "r2pipe.open_base.OpenBase.cmd",
    "ر_2_بيب_افتح_أساس_افتح_أساس_كمد_2": "r2pipe.open_base.OpenBase.cmd2",
    "ر_2_بيب_افتح_أساس_افتح_أساس_كمد_2_ج": "r2pipe.open_base.OpenBase.cmd2j",
    "ر_2_بيب_افتح_أساس_افتح_أساس_كمد_J": "r2pipe.open_base.OpenBase.cmdJ",
    "ر_2_بيب_افتح_أساس_افتح_أساس_كمدج": "r2pipe.open_base.OpenBase.cmdj",
    "ر_2_بيب_افتح_أساس_افتح_أساس_كويت": "r2pipe.open_base.OpenBase.quit",
    "ر_2_بيب_افتح_أساس_افتح_أساس_لوكال_سيسيونس": "r2pipe.open_base.OpenBase.local_sessions",
    "ر_2_بيب_افتح_أساس_افتح_أساس_ينفاليدات_ذاكرة_مؤقتة": "r2pipe.open_base.OpenBase.invalidate_cache",
    "ر_2_بيب_افتح_أساس_جلب_رادار_مسار": "r2pipe.open_base.get_radare_path",
    "ر_2_بيب_افتح_أساس_جو_2_بو": "r2pipe.open_base.jo2po",
    "ر_2_بيب_افتح_أساس_نورماليز_افتح_تارجيت": "r2pipe.open_base.normalize_open_target",
    "ر_2_بيب_افتح_أساس_ين_ر_2": "r2pipe.open_base.in_r2",
    "ر_2_بيب_افتح_أساس_ين_رلانج": "r2pipe.open_base.in_rlang",
    "ر_2_بيب_افتح_اسينك_افتح": "r2pipe.open_async.open",
    "ر_2_بيب_افتح_اسينك_افتح_أغلق": "r2pipe.open_async.open.close",
    "ر_2_بيب_افتح_اسينك_افتح_اكلوس": "r2pipe.open_async.open.aclose",
    "ر_2_بيب_افتح_اسينك_افتح_انتظار": "r2pipe.open_async.open.wait",
    "ر_2_بيب_افتح_اسينك_افتح_كمد_2": "r2pipe.open_async.open.cmd2",
    "ر_2_بيب_افتح_اسينك_افتح_كمد_J": "r2pipe.open_async.open.cmdJ",
    "ر_2_بيب_افتح_اسينك_افتح_كمدج": "r2pipe.open_async.open.cmdj",
    "ر_2_بيب_افتح_اسينك_افتح_كويت": "r2pipe.open_async.open.quit",
    "ر_2_بيب_افتح_تزامن_افتح": "r2pipe.open_sync.open",
    "ر_2_بيب_افتح_تزامن_نو_ورلوبين": "r2pipe.open_sync.no_urlopen",
    "ر_2_بيب_فيرسيون": "r2pipe.version",
    "ر_2_بيب_لوكال_سيسيونس": "r2pipe.local_sessions",
    "ر_2_بيب_ناتيف_R_كور": "r2pipe.native.RCore",
    "ر_2_بيب_ناتيف_R_كور_فري": "r2pipe.native.RCore.free",
    "ر_2_بيب_ناتيف_R_كور_كمد_نص": "r2pipe.native.RCore.cmd_str",
    "ر_2_بيب_ناتيف_ادريس_هولدير": "r2pipe.native.AddressHolder",
    "ر_2_بيب_ناتيف_جلب_كتيب_فروم_اسم": "r2pipe.native.get_ctype_from_name",
    "ر_2_بيب_ناتيف_ر_2_ليب": "r2pipe.native.r2lib",
    "ر_2_بيب_ناتيف_ريجيستير": "r2pipe.native.register",
    "ر_2_بيب_ناتيف_ورابيد_R_ميثود": "r2pipe.native.WrappedRMethod",
    "ر_2_بيب_ناتيف_ورابيد_ابي_ميثود": "r2pipe.native.WrappedApiMethod",
    "ر_2_بيب_ين_ر_2": "r2pipe.in_r2",
}

R2PIPE_CONSTS = {
    "ر_2_بيب_افتح_أساس_PIPE": "r2pipe.open_base.PIPE",
    "ر_2_بيب_افتح_تزامن_PIPE": "r2pipe.open_sync.PIPE",
    "ر_2_بيب_فيرسيون_2": "r2pipe.VERSION",
}

IMPORT_MODULES = ['r2pipe', 'r2pipe.native', 'r2pipe.open_async', 'r2pipe.open_base', 'r2pipe.open_sync']
IMPORT_CHECK = r"(?<![\w.])(?:r2pipe)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

R2PIPE_HELP = [
    "# r2pipe - مكتبة r2pipe للغة APL",
]

_R2PIPE_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _r2pipe_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in R2PIPE_CONSTS:
        return R2PIPE_CONSTS[word]
    if word in R2PIPE_FUNCS:
        return R2PIPE_FUNCS[word] + (open_paren or "")
    return match.group(0)


def R2PIPE_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _R2PIPE_TOKEN.sub(_r2pipe_replace, text)
