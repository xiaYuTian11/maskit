#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""NER 后端 A/B 评测（U6）：内置中文 BERT vs AstrLink Guard。

为什么需要它
------------
换后端的决定不能靠"文档说它更快"。本脚本用**同一份人工标注语料**跑两个后端，
输出召回率 / 精确率 / 切碎率 / 每千字耗时，让切换有数据支撑。

指标口径
--------
- 召回 recall：gold 实体被"命中"的比例。命中 = 存在同类型预测、且字符区间相交
  （不做严格等值：边缘多吞一个字也算命中，否则会把"稍微多遮"和"漏遮"混为一谈）。
- 精确 precision：预测里**落在 gold 范围内**的比例。只看三类实体（NAME/ORG/ADDR）。
- 切碎 frag：gold 实体被 **>1 个**同类预测碎片覆盖的比例。这是用户抱怨的
  "一个完整敏感词被识别成多个"的量化指标，越低越好。
- 耗时：`ms/1k字` 与逐条 p50。会先清缓存（`set_backend` 会清）并做一次预热，
  预热不计入统计。

隐私
----
语料全部为人工编写的合成样例，且**不打印任何原文**：需要细节时只输出
（类型, 长度, 偏移）三元组与语料 sha256。号码/证件类样例一律片段拼接构造，
不写字面量（见 AGENTS.md §3.9）。

用法
----
    python scripts/eval_ner_backends.py                # 有哪个后端跑哪个
    python scripts/eval_ner_backends.py --repeat 3     # 每句重复计时 3 次取中位
    python scripts/eval_ner_backends.py --json out.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import ner_engine as ner  # noqa: E402

NAME, ORG, ADDR = "NAME", "ORG", "ADDR"

# ── 语料 ────────────────────────────────────────────────────────────────────
# 每条 = (文本, [(类型, 原文), ...])；原文用于在文本里定位 gold 区间。
# 覆盖：常规人名/机构/地址、易被切成两截的长机构、易误报的短名与常见词、
# 以及**无人可遮**的负例（用来量精确率）。
CASES: list[tuple[str, list[tuple[str, str]]]] = [
    # 常规：带上下文标签的人名
    ("联系人张伟，电话已登记。", [(NAME, "张伟")]),
    ("经办人李娜，请于本周内回复。", [(NAME, "李娜")]),
    ("法定代表人王国强签字确认。", [(NAME, "王国强")]),
    ("负责人陈晓梅负责该项目的验收。", [(NAME, "陈晓梅")]),
    ("客户赵子龙反馈说页面打不开。", [(NAME, "赵子龙")]),
    ("会计刘敏核对上月流水。", [(NAME, "刘敏")]),
    ("收货人孙丽华，地址见下。", [(NAME, "孙丽华")]),
    ("审核人周杰，复核人吴磊。", [(NAME, "周杰"), (NAME, "吴磊")]),
    # 长机构：最容易被"切碎"的一类
    ("国家税务总局重庆市税务局发布公告。", [(ORG, "国家税务总局重庆市税务局")]),
    ("中国工商银行股份有限公司重庆市分行营业部已完成年检。", [(ORG, "中国工商银行股份有限公司重庆市分行营业部")]),
    ("重庆两江新区开发投资集团有限公司中标。", [(ORG, "重庆两江新区开发投资集团有限公司")]),
    ("华为技术有限公司与中兴通讯股份有限公司签署协议。",
     [(ORG, "华为技术有限公司"), (ORG, "中兴通讯股份有限公司")]),
    ("中国建设银行重庆渝北支行办理业务。", [(ORG, "中国建设银行重庆渝北支行")]),
    ("西南政法大学法学院召开会议。", [(ORG, "西南政法大学法学院")]),
    # 地址：长短不一，跨窗易断
    ("地址：重庆市渝北区龙溪街道松牌路一百二十三号。", [(ADDR, "重庆市渝北区龙溪街道松牌路一百二十三号")]),
    ("住址为重庆市江北区观音桥步行街九号。", [(ADDR, "重庆市江北区观音桥步行街九号")]),
    ("寄到四川省成都市武侯区人民南路四段。", [(ADDR, "四川省成都市武侯区人民南路四段")]),
    ("办公地点在北京市海淀区中关村大街一号院。", [(ADDR, "北京市海淀区中关村大街一号院")]),
    ("仓库位于重庆市沙坪坝区西永微电园。", [(ADDR, "重庆市沙坪坝区西永微电园")]),
    # 混合：一句里三类都有
    ("张伟代表重庆钢铁股份有限公司与李娜签订合同。",
     [(NAME, "张伟"), (ORG, "重庆钢铁股份有限公司"), (NAME, "李娜")]),
    ("请把材料交给财务部王芳，地址是重庆市南岸区南坪西路。",
     [(NAME, "王芳"), (ADDR, "重庆市南岸区南坪西路")]),
    ("四川长虹电器股份有限公司的对接人何军已到重庆。",
     [(ORG, "四川长虹电器股份有限公司"), (NAME, "何军")]),
    # 负例：不含三类实体（量精确率 / 误报）
    ("这个函数返回 JSON 结构，字段名保持不变。", []),
    ("今天的构建失败了，日志在 artifacts 目录下。", []),
    ("把 max_tokens 调到 4096 再试一次。", []),
    ("模型推理耗时下降了百分之三十。", []),
    ("请检查 SELECT 语句里的 WHERE 条件。", []),
    ("窗口重叠参数从五十调到六十。", []),
    ("这条日志的级别是 warning，不是 error。", []),
]


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _gold_spans(text: str, gold: list[tuple[str, str]]) -> list[tuple[str, int, int]]:
    out = []
    for typ, surface in gold:
        i = text.find(surface)
        if i < 0:
            raise SystemExit("语料自检失败：%s 不在文本中（sha=%s）" % (typ, _sha(text)))
        out.append((typ, i, i + len(surface)))
    return out


def _overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


def _score_case(text, gold, preds):
    """返回 dict：总量、命中、按类型的 gold/命中。"""
    spans = _gold_spans(text, gold)
    usable = [(p["type"], p["start"], p["end"]) for p in preds
              if p.get("type") in (NAME, ORG, ADDR)]
    hit_gold = 0
    frag = 0
    by_type: dict[str, list[int]] = {NAME: [0, 0], ORG: [0, 0], ADDR: [0, 0]}
    for typ, g0, g1 in spans:
        hits = [s for s in usable if s[0] == typ and _overlap(g0, g1, s[1], s[2])]
        if hits:
            hit_gold += 1
            by_type[typ][1] += 1
        by_type[typ][0] += 1
        # 切碎：同一 gold 被 >=2 个同类片段各覆盖一部分（都不是完整覆盖）
        full = [s for s in hits if s[1] <= g0 and s[2] >= g1]
        if len(hits) >= 2 and not full:
            frag += 1
    hit_pred = 0
    for typ, p0, p1 in usable:
        if any(t == typ and _overlap(g0, g1, p0, p1) for t, g0, g1 in spans):
            hit_pred += 1
    return {
        "hit_gold": hit_gold, "gold": len(spans), "hit_pred": hit_pred,
        "pred": len(usable), "frag": frag, "by_type": by_type,
    }


def _run_backend(backend: str, repeat: int) -> dict:
    installed = ner._backend_installed(backend)  # noqa: SLF001
    if not installed:
        return {"backend": backend, "installed": False}
    active = ner.set_backend(backend)
    if active != backend:
        return {"backend": backend, "installed": True, "error": "set_backend 回退到 %s" % active}
    # 预热：首次推理含权重加载（秒级），不能计进耗时
    ner.begin_budget(120.0)
    try:
        ner.extract_entities(CASES[0][0])
    finally:
        ner.end_budget()

    tot_hit_g = tot_gold = tot_hit_p = tot_pred = tot_frag = 0
    per_type = {NAME: [0, 0], ORG: [0, 0], ADDR: [0, 0]}
    per_case_ms: list[float] = []
    chars = 0
    misses: list[tuple[str, int]] = []
    for text, gold in CASES:
        best = None
        for _ in range(max(1, repeat)):
            # 必须清指纹缓存：否则第二轮起直接命中缓存得到 ~0ms 的假耗时
            # （2026-12-15 踩过，第一版脚本 p50 读出 0.0ms）。
            with ner._CACHE_LOCK:                      # noqa: SLF001
                ner._CACHE.clear()                     # noqa: SLF001
                ner._CACHE_CHARS = 0                   # noqa: SLF001
            ner.begin_budget(120.0)
            try:
                t0 = time.perf_counter()
                preds = ner.extract_entities(text)
                ms = (time.perf_counter() - t0) * 1000
            finally:
                ner.end_budget()
            best = ms if best is None else min(best, ms)
        per_case_ms.append(best)
        chars += len(text)
        sc = _score_case(text, gold, preds)
        tot_hit_g += sc["hit_gold"]
        tot_gold += sc["gold"]
        tot_hit_p += sc["hit_pred"]
        tot_pred += sc["pred"]
        tot_frag += sc["frag"]
        for typ, (tot, hit) in sc["by_type"].items():
            per_type[typ][0] += tot
            per_type[typ][1] += hit
        if sc["hit_gold"] < sc["gold"]:
            misses.append((_sha(text), sc["gold"] - sc["hit_gold"]))
    total_ms = sum(per_case_ms)
    return {
        "backend": backend,
        "installed": True,
        "cases": len(CASES),
        "chars": chars,
        "gold": tot_gold,
        "pred": tot_pred,
        "recall": (tot_hit_g / tot_gold) if tot_gold else 0.0,
        "precision": (tot_hit_p / tot_pred) if tot_pred else 0.0,
        "frag": (tot_frag / tot_gold) if tot_gold else 0.0,
        "recall_by_type": {t: (v[1] / v[0] if v[0] else 0.0) for t, v in per_type.items()},
        "ms_per_1k": (total_ms / chars * 1000.0) if chars else 0.0,
        "ms_p50": statistics.median(per_case_ms) if per_case_ms else 0.0,
        "ms_total": total_ms,
        "miss_cases": misses,
    }


def _fmt(row: dict) -> str:
    if not row.get("installed"):
        return "%-10s  未安装，跳过" % row["backend"]
    if row.get("error"):
        return "%-10s  %s" % (row["backend"], row["error"])
    rt = row["recall_by_type"]
    return ("%-10s  n=%-3d  recall=%5.1f%%  precision=%5.1f%%  frag=%5.1f%%  "
            "ms/1k=%6.1f  p50=%6.1fms  漏句=%d\n"
            "           按类型召回：NAME %5.1f%%  ORG %5.1f%%  ADDR %5.1f%%"
            % (row["backend"], row["cases"], row["recall"] * 100,
               row["precision"] * 100, row["frag"] * 100,
               row["ms_per_1k"], row["ms_p50"], len(row["miss_cases"]),
               rt[NAME] * 100, rt[ORG] * 100, rt[ADDR] * 100))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="NER 后端 A/B 评测")
    ap.add_argument("--repeat", type=int, default=1, help="每句重复次数（取最小耗时）")
    ap.add_argument("--json", help="把结果写到该文件")
    ap.add_argument("--backends", default=",".join(ner.NER_BACKENDS.keys()))
    args = ap.parse_args(argv)

    corpus_sha = _sha("|".join(t for t, _ in CASES))
    print("语料：%d 句 / %d 字 / sha=%s（不打印原文）"
          % (len(CASES), sum(len(t) for t, _ in CASES), corpus_sha))
    if not ner.is_ner_available():
        print("内置模型不可用，无法评测")
        return 2

    rows = []
    for backend in [b.strip() for b in args.backends.split(",") if b.strip()]:
        row = _run_backend(backend, args.repeat)
        rows.append(row)
        print(_fmt(row))

    if args.json:
        Path(args.json).write_text(json.dumps({
            "corpus_sha": corpus_sha, "cases": len(CASES), "rows": rows,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        print("已写入 %s" % args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())