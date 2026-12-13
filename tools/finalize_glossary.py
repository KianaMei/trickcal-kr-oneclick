# -*- coding: utf-8 -*-
"""Finalize the name glossary: apply hand-checked decisions to glossary_auto.tsv and write
  <ROOT>/名字对照表.tsv, <ROOT>/名字对照表.md  and a copy for the tool (Trickcal_OneClick/names/).
The Chinese column is always the community author's (如日然人, 12/10 patch) most frequent rendering."""
import sys, os, csv, re, collections

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "Trickcal_OneClick")
auto = {}
for line in open(os.path.join(HERE, "glossary_auto.tsv"), encoding="utf-8").read().split("\n")[1:]:
    if line.strip():
        c = line.split("\t")
        auto[c[0]] = {"cn": c[1], "alt": c[2], "n": int(c[3]), "cat": c[4], "en": c[5]}

# final Chinese renderings (hand-checked against the author's own lines)
FINAL = {
    "나타": "娜塔", "에피카": "埃皮卡", "델리아": "黛莉娅", "벨벳": "薇尔薇特", "실비아": "希尔维娅", "아네트": "阿妮特",
    "아일라": "阿依拉", "머스크": "穆斯克", "텀블러": "保温杯", "프로스트 노바": "霜冻新星", "아르엘": "阿尔埃尔",
    "파이타": "派塔", "벨리티엔": "贝丽缇恩", "에르피엔": "埃尔皮恩", "목도룡": "木刀龙", "앵커": "锚点",
    "스내치": "斯纳奇", "구라페": "古拉菲", "캐노아": "卡诺阿", "칼라모리": "卡拉莫里", "오리카": "奥莉卡",
    "떡상 응원봉": "暴涨应援棒", "별지기": "星之守望者", "별림": "星灵", "성주": "领主", "비상벨": "紧急警报铃",
    "경고등": "警示灯", "적신호": "红色信号", "고위 사제": "高阶祭司", "고위 마녀": "高阶魔女", "최고위 마녀": "最高位魔女",
    "비상구": "紧急出口", "볼케니카": "火山尼卡", "에다": "艾达", "에심당": "艾心堂", "심해 대격돌": "深海大激战",
    "소방 훈련": "消防演习", "대피 훈련": "疏散演习", "소방 대장": "消防队长", "수렵 면허권": "狩猎许可证",
    "모면도다": "孤注一掷", "모 아니면 도": "不成功便成仁", "달님": "月亮大人", "달바라기 꽃": "月见花",
    "사제장": "祭司长", "수집품": "收藏品", "매듭 빵": "纽结面包", "폭탄마": "炸弹狂", "사이렌": "警报器",
    "왕사탕": "红糖", "킹짱비타K": "王者维他K", "모듬회 만": "什锦会湾", "두목": "老大", "비상 탈출": "紧急逃生",
    "스프링클러": "洒水器", "교주님": "教主大人", "여왕님": "女王陛下", "세계수님": "世界树大人", "최대 HP": "最大HP",
    "보호막": "护盾", "안전 보호막": "安全护盾", "업적": "成就", "파트": "帕特拉", "빵주카포": "面包舟加农炮",
    "그윈": "格温", "아이리스": "莉丝", "크레페": "可丽饼", "마에스트로": "大师", "유미미": "刘美美", "팽이": "陀螺",
    "오이": "黄瓜", "눈가림": "蒙眼", "스패럿": "斯帕洛", "글레이시아": "格莱西亚", "우로롱": "乌洛隆",
    "벨라도나": "贝拉多娜", "누루링": "努鲁灵", "별사탕": "星星糖", "떡국": "年糕汤", "미숫가루": "米浆",
    "빵주": "面包舟", "드림랜드": "梦境之地", "오들섬": "奥德岛", "라바링": "熔岩灵", "엘리프": "水晶叶",
    "고위 사제": "高阶祭司", "방호관": "防护官", "부 방호관": "副防护官", "보좌관": "辅佐官", "서기관": "书记官",
    "어사이드": "坨格", "떡상": "暴涨", "긴급 출동": "紧急出动", "위험 신호": "危险信号", "기억 파편": "记忆碎片",
    "모집권": "招募券", "모집 티켓": "招募券", "넉백": "击退", "기절": "眩晕", "재사용 대기시간": "冷却时间",
    "디버프": "减益", "편성": "编入", "고학년 스킬": "高年级技能", "저학년 스킬": "低年级技能", "테마극장": "主题剧场",
    "해역": "海域", "스토리": "剧情", "광기": "狂热", "우울": "忧愁", "냉정": "冷静", "활발": "活泼", "순수": "纯真",
    "소방": "消防", "정령산": "灵山", "훈련": "训练", "교주": "教主", "사도": "使徒", "마녀": "魔女", "요정": "仙灵",
    "엘프": "精灵", "정령": "元灵", "교단": "教团", "세계수": "世界树", "모나티엄": "莫纳蒂姆", 
}
# other spellings the author also used (kept so old lines can be recognised)
ALT = {
    "구라페": "古拉佩", "캐노아": "卡诺娅", "아르엘": "阿尔艾尔", "적신호": "红灯", "모면도다": "不成功便成仁；成败在此一举",
    "비상벨": "紧急警铃；警铃", "스프링클러": "喷淋装置；喷水器", "에심당": "埃心堂；艾辛堂", "달바라기 꽃": "向月花；望月花；向日葵",
    "눈가림": "致盲", "사제장": "司祭长；大祭司", "프로스트 노바": "霜星", "볼케니카": "沃尔凯尼卡", "텀블러": "坦布勒",
    "오리카": "欧莉卡", "에다": "埃达", "사이렌": "警笛", "아일라": "依拉", "비상구": "安全出口", "두목": "头头",
    "폭탄마": "爆弹魔", "모집 티켓": "使徒招募券", 
}
EN_FIX = {"에르핀": "Erpin", "세바스티안": "", "사망": "", "아멜리아": "Amelia", "엘레나": "Elena", "비비": "Vivi",
          "나타": "", "이드": "Ed", "벨리타": "Belita", "뮤트": "Mute", "아일라": "Ayla", "크레페": "Crepe", "마에스트로": "Maestro", "머스크": "", "텀블러": "", "우로롱": "", "누루링": "", "라바링": "", "목도룡": "", "앵커": "", "스내치": "", "구라페": "", "캐노아": "", "칼라모리": "", "오리카": "", "로네": "Rohne", "리뉴아": "Renewa", "시온": "Xion", "셰럼": "Sherum", "에다": "Eda"}
EXCLUDE = set("안전 불감증 달바라기 오늘 유령 소녀 커피 히히 빌런 당근 거울 사진 스승 폭탄 포션 갑옷 선생 개그 요가 집까지 메시지 해파리 훈장 다이아 브레드 안전 불감증".split())
TERMS = set(l.strip() for l in open(os.path.join(HERE, "terms2.txt"), encoding="utf-8").read().split("\n") if l.strip() and not l.startswith("#"))
# characters without an English key family of their own
CHAR_NO_EN = set("머피 니펠 파이타 아르엘 사망 두두 벨라도나 그윈 카렌 세바스티안 나타 벨리타 뮤트 아일라 영춘 머스크 텀블러 우로롱 누루링 라바링 목도룡 앵커 스내치 구라페 캐노아 칼라모리 오리카".split())
PLACES = set("에르피엔 벨리티엔 모나티엄 볼케니카 프로스트 노바 에심당 모듬회 만 오들섬 정령산 엘리아스 글레이시아".split())
NOTE = {
    "다이아": "指角色时同「达雅」，指道具/货币时对方译作「钻石」，按语境判断，不收入本表",
    "브레드": "本版中是食物「面包」，不是角色名",
    "안전 불감증": "对方按语境意译（如「不太在意安全隐患」「安全意识淡薄」），没有固定译法",
    "모면도다": "前任防护官给墨菲起的绰号，出处台词解释为「要么全赢，要么全输」",
    "교주님": "对玩家角色的敬称；旁白或简称用「教主」",
    "여왕님": "对埃尔芬的敬称",
    "달님": "指月亮神时对方也用「月神」",
    "눈가림": "墨菲技能说明里对方写作「致盲」，状态列表里写作「蒙眼」",
    "스프링클러": "墨菲技能说明里对方写作「喷淋装置」",
    "텀블러": "夏夏会说话的水杯；对白里称呼它时对方早期也用过「坦布勒」",
}
rows = []
for kr, e in auto.items():
    if kr in EXCLUDE or not (e["cn"] or kr in FINAL):
        continue
    cn = FINAL.get(kr, e["cn"])
    alt = ALT.get(kr, "")
    # only hand-checked alternates are kept; the automatic ones are unreliable
    en = EN_FIX.get(kr, e["en"])
    if kr in TERMS and en not in ("Erpin",):
        en = ""
    if kr in CHAR_NO_EN or en:
        cat = "角色"
    elif kr in PLACES:
        cat = "地名/组织"
    else:
        cat = "术语/称谓"
    rows.append([kr, cn, alt, e["n"], cat, en, NOTE.get(kr, "")])
for kr in CHAR_NO_EN | {"빵주카포"}:
    if kr not in auto and kr in FINAL:
        rows.append([kr, FINAL[kr], "", 0, "角色" if kr in CHAR_NO_EN else "术语/称谓", "", ""])
for kr, note in NOTE.items():
    if kr in EXCLUDE and note:
        rows.append([kr, "", "", 0, "备注", "", note])
order = {"角色": 0, "地名/组织": 1, "术语/称谓": 2, "备注": 3}
rows.sort(key=lambda r: (order.get(r[4], 9), -r[3]))
out_tsv = os.path.join(ROOT, "名字对照表.tsv")
with open(out_tsv, "w", encoding="utf-8-sig", newline="\n") as f:
    f.write("韩文\t中文\t对方的其他写法\t出现行数\t类别\t英文键名\t备注\n")
    for r in rows:
        f.write("\t".join(str(x) for x in r) + "\n")
os.makedirs(os.path.join(TOOL, "names"), exist_ok=True)
with open(os.path.join(TOOL, "names", "名字对照表.tsv"), "w", encoding="utf-8", newline="\n") as f:
    f.write("韩文\t中文\t对方的其他写法\t出现行数\t类别\t英文键名\t备注\n")
    for r in rows:
        f.write("\t".join(str(x) for x in r) + "\n")
md = ["# Trickcal 汉化 名字对照表", "",
      "译法全部取自如日然人的汉化包（2026-12-10 版，游戏版本 10704）。以后翻译新增文本时，名字、地名、称谓一律按本表；",
      "本表没有的新名字，等他的新包出来后补进本表。对方自己混用的写法记在「其他写法」一列，仅用于识别旧译文，新译文不使用。", "",
      "机器可读版：同目录的 `名字对照表.tsv`（打包工具 `Trickcal_OneClick` 打包时会按它检查）。", ""]
for cat in ("角色", "地名/组织", "术语/称谓", "备注"):
    part = [r for r in rows if r[4] == cat]
    if not part:
        continue
    md += [f"## {cat}（{len(part)} 条）", "", "| 韩文 | 中文 | 其他写法 | 出现行数 | 英文键名 | 备注 |", "|---|---|---|---|---|---|"]
    for r in part:
        md.append("| " + " | ".join(str(x).replace("|", "／") for x in [r[0], r[1] or "（不固定）", r[2], r[3] or "", r[5], r[6]]) + " |")
    md.append("")
with open(os.path.join(ROOT, "名字对照表.md"), "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(md))
print("rows:", len(rows), collections.Counter(r[4] for r in rows))
