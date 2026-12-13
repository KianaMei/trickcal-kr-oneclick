# -*- coding: utf-8 -*-
"""Build the authoritative name glossary from the community author's 12/10 patch.

Columns: korean, chinese (the author's most frequent rendering), alts (other renderings he also used, with share),
rows, category, en (English name from the story key family), note.

usage: python build_glossary.py B_PACKAGES OUT_TSV
"""
import sys, os, re, json, collections, random
import UnityPy
import msgpack
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import trickcal_crypto as tc

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "Trickcal_OneClick")
B, OUT = sys.argv[1], sys.argv[2]
MK = bytes.fromhex(open(os.path.join(TOOL, "cache", "latest_key.json"), encoding="utf-8").read().split('"master_key": "')[1].split('"')[0])
ORIG = os.path.join(TOOL, "work_pull", "orig_table")
SYL = re.compile(r"[\uac00-\ud7a3]")
TAG = re.compile(r"<[^<>]*>")
STOPCH = set("的了是我你不他她它们这那有就都也么什在是不呢吧啊吗于与和跟把被让向对着给")
SUF = ["大人", "小姐", "姐姐", "哥哥", "陛下", "殿下", "老师", "师父", "女士", "先生"]


def load(d, ui):
    p = os.path.join(d, "f3480ad8d009da8fa.client" if ui else os.path.join("paged", "t3c64b81c5973313d"))
    if not os.path.exists(p):
        p = os.path.join(d, "table", "f3480ad8d009da8fa.client" if ui else os.path.join("paged", "t3c64b81c5973313d"))
    env = UnityPy.load(p)
    if ui:
        ta = next(o for o in env.objects if o.type.name == "TextAsset")
        nm, s = tc.read_textasset_bytes(ta)
        _, _, info = tc.parse_ui_plaintext(tc.decrypt_v2(s, nm, MK))
        return dict(zip([f"0x{h:016x}" for h in info["hashes"]], info["values"]))
    res = {}
    for o in env.objects:
        if o.type.name != "TextAsset":
            continue
        nm, s = tc.read_textasset_bytes(o)
        if "Index" in nm:
            continue
        d_ = msgpack.unpackb(tc.decode_lz4_block_array(tc.decrypt_v2(s, nm, MK)), raw=False)
        if isinstance(d_, dict):
            res.update({k: v for k, v in d_.items() if isinstance(v, str)})
    return res


triples = []  # (key, kr, cn)
for ui in (True, False):
    o, b = load(ORIG, ui), load(B, ui)
    for k, kr in o.items():
        cn = b.get(k)
        if cn is not None and not SYL.search(cn) and cn != kr:
            triples.append((k, kr, cn))
G = collections.Counter()
for _, _, cn in random.Random(3).sample(triples, min(60000, len(triples))):
    for run in re.findall(r"[\u4e00-\u9fff]+", TAG.sub("", cn)):
        for L in (2, 3, 4, 5):
            for i in range(len(run) - L + 1):
                G[run[i:i + L]] += 1


def grams(cn):
    out = set()
    for run in re.findall(r"[\u4e00-\u9fff]+", TAG.sub("", cn)):
        for L in range(2, 7):
            for i in range(len(run) - L + 1):
                out.add(run[i:i + L])
    return out


def heads(name, rows=None):
    """cluster heads (longest forms) with coverage among rows mentioning the name"""
    pat = re.compile(r"(?<![가-힣])" + re.escape(name))
    R = [(kr, cn) for kr, cn in (rows or [(k_, c_) for _, k_, c_ in triples]) if pat.search(kr)]
    n = len(R)
    if n == 0:
        return [], 0
    cov = collections.Counter()
    for kr, cn in R:
        cov.update(grams(cn))
    cands = [(g, c / n) for g, c in cov.items() if c / n >= 0.2 and g[0] not in STOPCH and g[-1] not in STOPCH]
    cands.sort(key=lambda x: (-len(x[0]), -x[1]))
    hs = []
    for g, c in cands:
        if any(g in h and c <= hc + 1e-9 for h, hc in hs):
            continue  # fragment of a longer form that is at least as frequent
        spread = (G.get(g, 0) / 60000) * len(triples) / n
        if n >= 20 and spread > 3.0 and c < 0.95:
            continue  # a general word that merely co-occurs
        hs.append((g, c))
    # drop heads that are a longer glued version of a shorter head with (much) higher coverage
    keep = []
    for g, c in hs:
        gl = False
        for h, hc in hs:
            if h != g and h in g and hc > c + 0.25:
                gl = True
        if not gl:
            keep.append((g, c))
    keep.sort(key=lambda x: (-round(x[1], 1), -len(x[0])))
    return keep, n


def trim(g):
    for s in SUF:
        if g.endswith(s) and len(g) - len(s) >= 2:
            return g[: len(g) - len(s)]
    return g


# ---- 0) hand-checked name list + terms
curated = [l.split("\t")[0].strip() for l in open(os.path.join(HERE, "names.tsv"), encoding="utf-8").read().split("\n") if l.strip() and not l.startswith("#")]
terms = [l.strip() for l in open(os.path.join(HERE, "terms2.txt"), encoding="utf-8").read().split("\n") if l.strip() and not l.startswith("#")]
EN_OF = {}
_any = collections.defaultdict(set)
for line in open(os.path.join(HERE, "family_names.txt"), encoding="utf-8").read().split("\n"):
    m = re.match(r"([A-Za-z0-9]+): KR=\[(.*?)\] CN=", line)
    if m:
        toks = [t.strip() for t in re.findall(r"'([^']+)'", m.group(2))]
        for t in toks:
            _any[t].add(m.group(1))
        if toks:
            EN_OF.setdefault(toks[0], m.group(1))  # a family's first-listed token is its character
for t, fams in _any.items():  # otherwise only when the token belongs to exactly one family
    if t not in EN_OF and len(fams) == 1:
        EN_OF[t] = next(iter(fams))

# ---- 1) characters from story key families
FAM = re.compile(r"^(Character(?:_Aside)?|Affinity|ScheduleStory|BreadCrumbDate|Memory|Home|ThemeEvent|Voice|Murphy)_([A-Za-z][A-Za-z0-9]*)")
PARTS = ["에게서", "에서는", "이라고", "라면서", "이라는", "라는", "이라도", "이라면", "에게", "에서", "으로는", "으로", "이라", "이랑", "이나", "님의", "님은", "님이", "님을", "님께", "님도", "님", "씨의", "씨는", "씨가", "씨를", "씨도", "씨", "이란", "이야", "이라니", "라니", "이", "가", "을", "를", "의", "와", "과", "도", "만", "은", "는"]
STOPW = set("교주 여왕 마녀 요정 사도 왕국 세계수 대장 부장 사제장 엘프 공주 언니 오빠 누나 형 이모 친구 모두 다들 너희 우리 저희 사람 녀석 훈련 꿈".split())
by_fam = collections.defaultdict(list)
for k, kr, cn in triples:
    m = FAM.match(k)
    if m:
        by_fam[m.group(2)].append((kr, cn))
entries = {}
for fam, R in by_fam.items():
    if len(R) < 20:
        continue
    tok = collections.Counter()
    for kr, cn in R:
        for w in re.findall(r"[가-힣]{2,6}", kr):
            base = w
            for p in PARTS:
                if w.endswith(p) and len(w) - len(p) >= 2:
                    base = w[: len(w) - len(p)]
                    break
            if base not in STOPW:
                tok[base] += 1
    best = None
    for t, _ in tok.most_common(8):
        hs, n = heads(t, R)
        if hs and hs[0][1] >= 0.9 and n >= 10 and len(trim(hs[0][0])) >= 2:
            spread = (G.get(hs[0][0], 0) / 60000) * len(triples) / n
            if spread <= 3.0:
                best = (t, hs, n)
                break
    if best:
        t, hs, n = best
        # only keep names that were confirmed by hand (or explicitly allowed); the family heuristic also grabs common words
        allowed = {"카렌"}
        if t not in entries and (t in set(curated) or t in allowed):
            entries[t] = {"korean": t, "heads": hs, "rows": n, "en": fam, "category": "角色"}

# ---- 2) curated names + terms
for t in list(dict.fromkeys(curated + terms)):
    if t in entries:
        if t in terms:
            entries[t]["category"] = "术语"
        if not entries[t]["en"]:
            entries[t]["en"] = EN_OF.get(t, "")
        continue
    hs, n = heads(t)
    if hs and n >= 2:
        entries[t] = {"korean": t, "heads": hs, "rows": n, "en": EN_OF.get(t, ""), "category": "术语" if t in terms else "名字"}

# ---- 3) first-listed Korean token of every story key family (catches characters missing from the hand list)
FAMTOP = {}
for line in open(os.path.join(HERE, "family_names.txt"), encoding="utf-8").read().split("\n"):
    m = re.match(r"([A-Za-z0-9]+): KR=\['([^']+)'", line)
    if m:
        FAMTOP.setdefault(m.group(2).strip(), m.group(1))
for t, fam in FAMTOP.items():
    if t in entries or t in STOPW or t in terms or len(t) < 2:
        continue
    hs, n = heads(t)
    if hs and n >= 20 and hs[0][1] >= 0.6 and len(trim(hs[0][0])) >= 2:
        spread = (G.get(hs[0][0], 0) / 60000) * len(triples) / n
        if spread <= 3.0:
            entries[t] = {"korean": t, "heads": hs, "rows": n, "en": fam, "category": "角色(待核)"}

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("korean\tchinese\talts\trows\tcategory\ten\n")
    for t, e in sorted(entries.items(), key=lambda x: (x[1]["category"], -x[1]["rows"])):
        top = trim(e["heads"][0][0])
        alts = " / ".join(f"{trim(g)}:{c:.2f}" for g, c in e["heads"][1:4] if trim(g) != top)
        f.write(f"{t}\t{top}\t{alts}\t{e['rows']}\t{e['category']}\t{e['en']}\n")
print("entries:", len(entries), "characters:", sum(1 for e in entries.values() if e["category"] == "角色"))
