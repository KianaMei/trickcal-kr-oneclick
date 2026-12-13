# -*- coding: utf-8 -*-
"""Rebase the translation memory onto the community author's 12/10 patch:
  * every row he translated -> his translation becomes the memory entry (UI by exact Korean text, story by key)
  * rows he left in Korean (filled from our own memory / translations) -> names aligned to 名字对照表
Prints every replacement it applies and every row that still needs a hand fix.
"""
import sys, os, re, json, gzip, random, collections, pickle
import UnityPy
import msgpack
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import trickcal_crypto as tc

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "Trickcal_OneClick")
B = sys.argv[1]
MK = bytes.fromhex(open(os.path.join(TOOL, "cache", "latest_key.json"), encoding="utf-8").read().split('"master_key": "')[1].split('"')[0])
ORIG = os.path.join(TOOL, "work_pull", "orig_table")
SYL = re.compile(r"[\uac00-\ud7a3]")
TAG = re.compile(r"<[^<>]*>")


def load(d, ui):
    p = os.path.join(d, "f3480ad8d009da8fa.client" if ui else os.path.join("paged", "t3c64b81c5973313d"))
    if not os.path.exists(p):
        p = os.path.join(d, "table", "f3480ad8d009da8fa.client" if ui else os.path.join("paged", "t3c64b81c5973313d"))
    env = UnityPy.load(p)
    if ui:
        ta = next(o for o in env.objects if o.type.name == "TextAsset")
        nm, s = tc.read_textasset_bytes(ta)
        _, _, info = tc.parse_ui_plaintext(tc.decrypt_v2(s, nm, MK))
        return dict(zip(info["hashes"], info["values"]))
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


tm = json.load(gzip.open(os.path.join(TOOL, "tm", "master_tm.json.gz"), "rt", encoding="utf-8"))
ui_key_cn = {}
for k, v in tm["ui_by_key"].items():
    ui_key_cn[tc.text_key_hash(k, MK)] = (k, v)
stats = collections.Counter()
fill = []
bpairs = []
for ui in (True, False):
    o, b = load(ORIG, ui), load(B, ui)
    for k, kr in o.items():
        if not SYL.search(kr):
            continue
        cn = b.get(k)
        if cn is not None and not SYL.search(cn) and cn != kr:
            bpairs.append((kr, cn))
            if ui:
                tm["ui_by_kr"][kr] = cn
            else:
                tm["story_by_key"][k] = cn
                tm["story_by_kr"][kr] = cn
            stats["author_ui" if ui else "author_story"] += 1
            continue
        if ui:
            v = tm["ui_by_kr"].get(kr)
            where = ("ui_by_kr", kr)
            if v is None and k in ui_key_cn:
                v, where = ui_key_cn[k][1], ("ui_by_key", ui_key_cn[k][0])
        else:
            v = tm["story_by_key"].get(k)
            where = ("story_by_key", k)
            if v is None:
                v, where = tm["story_by_kr"].get(kr), ("story_by_kr", kr)
        if v is not None and not SYL.search(v):
            fill.append((("ui" if ui else "story"), k, kr, v, where))
        else:
            stats["still_korean_" + ("ui" if ui else "story")] += 1
print("author rows adopted:", dict(stats), "| fill-in rows:", len(fill), dict(collections.Counter(f[0] for f in fill)))

random.Random(5).shuffle(bpairs)
BG = set()
for kr, cn in bpairs[:60000]:
    for run in re.findall(r"[\u4e00-\u9fff]+", TAG.sub("", cn)):
        for L in range(2, 7):
            for i in range(len(run) - L + 1):
                BG.add(run[i:i + L])
OLD = set()
if os.path.exists(os.path.join(HERE, "tm_grams.pkl")):
    OLD = pickle.load(open(os.path.join(HERE, "tm_grams.pkl"), "rb"))

gl = []
for line in open(os.path.join(ROOT, "名字对照表.tsv"), encoding="utf-8-sig").read().split("\n")[1:]:
    if line.strip():
        c = line.split("\t")
        if c[1]:
            gl.append((c[0], c[1], [a for a in re.split("[；;]", c[2]) if a.strip()], c[4]))
gl.append(("머스크", "穆斯克", ["麝香"], "角色"))
known_cn = {cn for _, cn, _, _ in gl} | {a for _, _, alts, _ in gl for a in alts}
HONORIFIC = [("교주님", "教主大人", "教主"), ("여왕님", "女王陛下", "女王"), ("세계수님", "世界树大人", "世界树"),
             ("달님", "月亮大人", "月亮"), ("사제장", "祭司长", "大祭司"), ("요정", "仙灵", "精灵"), ("정령", "元灵", "精灵")]
unresolved = []


def fix_names(kr, cn, part, key):
    changed = False
    for name, std, alts, cat in gl:
        if cat not in ("角色", "地名/组织") or std in cn or not re.search(r"(?<![가-힣])" + re.escape(name), kr):
            continue
        hit = [a for a in alts if a in cn]
        if hit:
            for a in hit:
                cn = cn.replace(a, std)
                print(f"   [{name}] {a} -> {std}")
                changed = True
            continue
        cands = set()
        for run in re.findall(r"[\u4e00-\u9fff]+", TAG.sub("", cn)):
            for L in range(max(2, len(std) - 1), min(6, len(std) + 2) + 1):
                for i in range(len(run) - L + 1):
                    g = run[i:i + L]
                    if g not in BG and g not in OLD and g not in known_cn and not any(k in g for k in known_cn):
                        cands.add(g)
        if len(cands) == 1:
            g = next(iter(cands))
            cn = cn.replace(g, std)
            print(f"   [{name}] {g} -> {std}  (ad-hoc spelling)")
            changed = True
        else:
            unresolved.append((part, key, name, std, kr[:70].replace("\n", " "), cn[:70].replace("\n", " "), sorted(cands)[:3]))
    for name, std, short in HONORIFIC:
        if name in ("요정", "정령") and "엘프" in kr:
            continue  # 精灵 may legitimately stand for 엘프 in the same row
        if std not in cn and re.search(r"(?<![가-힣])" + re.escape(name), kr) and short in cn:
            cn = cn.replace(short, std)
            print(f"   [{name}] {short} -> {std}")
            changed = True
    return cn, changed


n = 0
for part, k, kr, v, where in fill:
    new, changed = fix_names(kr, v, part, k)
    if changed:
        n += 1
        tm[where[0]][where[1]] = new
print("fill-in rows with fixes:", n, "| unresolved name rows:", len(unresolved))
for u in unresolved:
    print("   !", u[0], str(u[1])[-26:], "|", u[2], "->", u[3], "|", u[4], "=>", u[5], "|", u[6])
tm["meta"] = {
    "updated_at": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
    "ui_by_key": len(tm["ui_by_key"]), "ui_by_kr": len(tm["ui_by_kr"]),
    "story_by_key": len(tm["story_by_key"]), "story_by_kr": len(tm["story_by_kr"]),
    "note": "以如日然人 2026-12-10 汉化包为底（他已翻译的行全部采用其译文）；其未翻译的行由本工具补齐，名字按《名字对照表》",
}
with gzip.open(os.path.join(TOOL, "tm", "master_tm.json.gz"), "wt", encoding="utf-8", compresslevel=6) as f:
    json.dump(tm, f, ensure_ascii=False)
print("saved tm")
