"""
detectors.py - SQLI-Guard proposed detector and the three literature baselines.

Detectors implemented
---------------------
SqliGuard        : proposed two-stage detector (lexical pre-filter + weighted
                   normalised-feature scoring). Interpretable, training-free
                   apart from a single decision threshold, and portable to
                   PL/SQL and to MongoDB.
RegexBaseline    : single-layer signature regular expression, representing the
                   classic web-application-firewall rule set.
BlacklistBaseline: naive keyword blacklist.
MlBaseline       : character n-gram TF-IDF + logistic regression.

Every detector exposes predict(payload) -> int (1 malicious, 0 benign).
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Shared normalisation
# ---------------------------------------------------------------------------

_INLINE_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_CHR_CALL = re.compile(r"chr\s*\(\s*(\d{1,3})\s*\)")
_WS = re.compile(r"[\s+\t\r\n]+")

SQL_KEYWORDS = (
    "select", "union", "insert", "update", "delete", "drop", "truncate",
    "alter", "grant", "revoke", "exec", "execute", "declare", "cast",
    "convert", "having", "where", "from", "order", "group", "sleep",
    "waitfor", "benchmark", "substr", "substring", "ascii", "char",
    "concat", "null", "like", "between", "shutdown", "or", "and",
)

RISK_CHARS = set("'\";=()%{}$\\-*|<>#")


def normalise(payload: str) -> str:
    """Canonicalise an input so that obfuscated payloads collapse onto their
    plain form: percent-decoding, comment stripping, CHR() folding,
    whitespace collapsing and case folding."""
    text = payload
    for _ in range(2):                      # double-encoded payloads
        try:
            decoded = urllib.parse.unquote_plus(text)
        except Exception:                   # pragma: no cover
            break
        if decoded == text:
            break
        text = decoded
    text = text.lower()
    text = _INLINE_COMMENT.sub(" ", text)
    text = text.replace("/**/", " ")
    text = _CHR_CALL.sub(lambda m: chr(int(m.group(1)) % 256), text)
    text = _WS.sub(" ", text)
    return text.strip()


# ---------------------------------------------------------------------------
# Proposed detector
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Feature:
    name: str
    weight: float
    pattern: re.Pattern | None = None
    custom: str | None = None


def _mk(name: str, weight: float, rx: str) -> Feature:
    return Feature(name, weight, re.compile(rx, re.IGNORECASE | re.DOTALL))


FEATURES: tuple[Feature, ...] = (
    _mk("f02_union_select", 3.0, r"\bunion\b\s*(all\s*)?\bselect\b"),
    _mk("f03_stacked_query", 3.0,
        r";\s*(drop|delete|update|insert|grant|revoke|shutdown|truncate|alter|exec)\b"),
    _mk("f05_time_delay", 3.0,
        r"\b(dbms_lock\.sleep|dbms_session\.sleep|sleep|pg_sleep|benchmark)\s*\(|waitfor\s+delay"),
    _mk("f06_blind_probe", 2.5,
        r"\b(ascii|ord)\s*\(\s*(substr|substring)|\b(substr|substring|length)\s*\(\s*\(?\s*select\b"),
    _mk("f07_subselect", 2.0, r"\bselect\b.{0,60}\bfrom\b"),
    _mk("f08_metadata_object", 2.0,
        r"\b(all_tables|user_tables|all_tab_columns|all_users|information_schema"
        r"|v\$version|pg_catalog|sqlite_master|msysobjects)\b|\bfrom\s+dual\b"),
    _mk("f09_error_channel", 3.0,
        r"\b(utl_inaddr|ctxsys\.|extractvalue|updatexml|xmltype|@@version)"
        r"|convert\s*\(\s*int"),
    _mk("f10_ddl_dml", 3.0,
        r"\bdrop\s+(table|database)\b|\bdelete\s+from\b|\bupdate\s+\w+\s+set\b"
        r"|\binsert\s+into\b|\bgrant\s+\w+\s+to\b|\btruncate\s+table\b|\bshutdown\b"),
    _mk("f11_quote_break", 2.0, r"['\"]\s*(or\b|and\b|union\b|;|--|\)|\|\|)"),
    _mk("f13_nosql_operator", 3.0,
        r"\$(ne|gte|gt|lte|lt|regex|where|expr|function|in|nin|or|and|comment)\b"),
    _mk("f14_credential_bypass", 2.0, r"\b(admin|administrator|root|sa)\s*['\"]"),
    _mk("f15_order_by_probe", 2.0, r"\border\s+by\s+(\d+|['\"])"),
    _mk("f16_having_probe", 2.0, r"\bhaving\b\s*\d+\s*(=|<|>)"),
    Feature("f01_tautology", 3.0, custom="tautology"),
    Feature("f04_comment_terminator", 1.5, custom="comment_term"),
    Feature("f12_encoding_evasion", 1.5, custom="encoding"),
    Feature("f17_keyword_density", 1.5, custom="density"),
)

_TAUT = re.compile(
    r"(?:\b(?:or|and|xor)\b|\|\|)[^a-z0-9]{0,4}"
    r"(?P<q1>['\"]?)(?P<lhs>[a-z0-9]{1,12})(?P=q1)\s*"
    r"(?P<op>=|<>|!=|>=|<=|>|<|\blike\b)\s*"
    r"(?P<q2>['\"]?)(?P<rhs>[a-z0-9]{1,12})(?P=q2)",
    re.IGNORECASE)
_TAUT_BETWEEN = re.compile(
    r"(?:\b(?:or|and)\b|\|\|)\s*(\d{1,6})\s+between\s+(\d{1,6})\s+and\s+(\d{1,6})",
    re.IGNORECASE)
_COMMENT_TERM = re.compile(r"(--|#)\s*[-\w]*\s*$")
_ENC = re.compile(r"%(27|22|3d|3b|20|09|2d)|\b0x[0-9a-f]{2,}|chr\s*\(", re.IGNORECASE)
_MIXED_KW = re.compile(
    r"\b(?=[A-Za-z]{2,10}\b)(?:[a-z]+[A-Z]|[A-Z]+[a-z][A-Z])[A-Za-z]*\b")


def _f_tautology(raw: str, norm: str) -> bool:
    m = _TAUT.search(norm)
    if m:
        a, b = m.group("lhs"), m.group("rhs")
        op = m.group("op").lower()
        if a == b:
            return True
        if a.isdigit() and b.isdigit():
            if op in ("=", "<>", "!="):
                return True
            if op in (">", ">=") and int(a) >= int(b):
                return True
            if op in ("<", "<=") and int(a) <= int(b):
                return True
        if op == "like" and a == b:
            return True
    if _TAUT_BETWEEN.search(norm):
        return True
    return False


def _f_comment_term(raw: str, norm: str) -> bool:
    if not _COMMENT_TERM.search(norm):
        return False
    # Only suspicious when the input also carries SQL punctuation or keywords.
    return bool(re.search(r"['\";=()]|\b(or|and|union|select)\b", norm,
                          re.IGNORECASE))


def _f_encoding(raw: str, norm: str) -> bool:
    if _ENC.search(raw):
        return True
    for m in _MIXED_KW.finditer(raw):
        if m.group(0).lower() in SQL_KEYWORDS:
            return True
    return False


def _f_density(raw: str, norm: str) -> bool:
    toks = set(re.findall(r"[a-z_$]+", norm))
    hits = len(toks & set(SQL_KEYWORDS) - {"or", "and", "null", "char"})
    return hits >= 3


_CUSTOM = {
    "tautology": _f_tautology,
    "comment_term": _f_comment_term,
    "encoding": _f_encoding,
    "density": _f_density,
}


@dataclass
class SqliGuard:
    """Proposed two-stage detector."""

    threshold: float = 3.0
    stage1_rejects: int = field(default=0, repr=False)
    calls: int = field(default=0, repr=False)

    # -- stage 1 -----------------------------------------------------------
    @staticmethod
    def _stage1_suspicious(payload: str) -> bool:
        """Cheap gate: an input with no risky character and no SQL keyword
        token cannot express an injection, so it is released immediately."""
        if any(c in RISK_CHARS for c in payload):
            return True
        low = payload.lower()
        for tok in re.findall(r"[a-z_]+", low):
            if tok in SQL_KEYWORDS:
                return True
        return False

    # -- stage 2 -----------------------------------------------------------
    def score(self, payload: str) -> tuple[float, list[str]]:
        norm = normalise(payload)
        total = 0.0
        fired: list[str] = []
        for f in FEATURES:
            hit = (_CUSTOM[f.custom](payload, norm) if f.custom
                   else bool(f.pattern.search(norm)))
            if hit:
                total += f.weight
                fired.append(f.name)
        return total, fired

    # -- public ------------------------------------------------------------
    def explain(self, payload: str) -> dict:
        self.calls += 1
        if not self._stage1_suspicious(payload):
            self.stage1_rejects += 1
            return {"score": 0.0, "features": [], "verdict": 0, "stage": 1}
        s, fired = self.score(payload)
        return {"score": s, "features": fired,
                "verdict": int(s >= self.threshold), "stage": 2}

    def predict(self, payload: str) -> int:
        if not self._stage1_suspicious(payload):
            return 0
        s, _ = self.score(payload)
        return int(s >= self.threshold)


# ---------------------------------------------------------------------------
# Baseline 1 - single-layer signature regex (classic WAF rule)
# ---------------------------------------------------------------------------

_SIGNATURE = re.compile(
    r"(\bor\b\s+\d+\s*=\s*\d+)"
    r"|(\bunion\b\s+select\b)"
    r"|(--\s*$)"
    r"|(;\s*drop\b)"
    r"|(\bexec\b\s*\()"
    r"|('\s*or\s*')"
    r"|(\bsleep\s*\()"
    r"|(\bdrop\s+table\b)"
    r"|(\bdelete\s+from\b)"
    r"|(\binsert\s+into\b)",
    re.IGNORECASE)


class RegexBaseline:
    name = "Single-layer signature regex"

    def predict(self, payload: str) -> int:
        return int(bool(_SIGNATURE.search(payload)))


# ---------------------------------------------------------------------------
# Baseline 2 - naive keyword blacklist
# ---------------------------------------------------------------------------

_BLACKLIST = ("select", "union", "insert", "update", "delete", "drop",
              "exec", "or", "and", "--", ";", "'", "\"", "sleep", "where")


class BlacklistBaseline:
    name = "Keyword blacklist"

    def predict(self, payload: str) -> int:
        low = payload.lower()
        return int(any(k in low for k in _BLACKLIST))


# ---------------------------------------------------------------------------
# Baseline 3 - character n-gram TF-IDF + logistic regression
# ---------------------------------------------------------------------------

class MlBaseline:
    name = "Char n-gram TF-IDF + logistic regression"

    def __init__(self) -> None:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import Pipeline
        self.pipe = Pipeline([
            ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                      min_df=2, max_features=20000,
                                      sublinear_tf=True)),
            ("clf", LogisticRegression(max_iter=2000, C=4.0,
                                       class_weight="balanced")),
        ])

    def fit(self, X: list[str], y: list[int]) -> "MlBaseline":
        self.pipe.fit(X, y)
        return self

    def predict(self, payload: str) -> int:
        return int(self.pipe.predict([payload])[0])

    def predict_many(self, X: list[str]):
        return self.pipe.predict(X)
