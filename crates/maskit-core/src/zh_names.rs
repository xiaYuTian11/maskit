//! 中文姓名启发层 `find_names` 的 Rust 等价内核。
//!
//! 算法与 `engine/zh_names.py::find_names` 逐行等价：
//! 1. 纯 ASCII 快路径直接返回空（无汉字不可能有中文姓名，且不产生任何分配）；
//!    非 ASCII 先做无分配 `any(is_han)` 快筛，再一次性转为 `Vec<char>`；
//! 2. 证据词并集（roles ∪ after ∪ before_verbs）用 Aho `find_overlapping_iter` 枚举
//!    **全部**出现位置（含重叠，避免短证据词屏蔽后面长证据词的窗口覆盖），
//!    取 `[max(0, cs - pre), min(n, ce + post))` 窗口并求并集，与 Python
//!    `_evidence_rx().finditer` 后并集 `cand` 集合完全一致；
//! 3. 只拜访「证据窗口内的姓氏首字」位置（`_SURNAME_HEAD_RX` 字符集合 = 单姓 ∪ 复姓首字），
//!    按位置升序用游标 `cursor` 模拟顺序跳词扫描：
//!    反例词分桶按长度降序跳过整词、名 2 字优先再 1 字、三条上下文证据至少一条。

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::{trim_generic_if_large, ERR_CONFIG, ERR_INVALID_UTF8};

#[derive(Debug, Deserialize)]
struct ZhNamesCfg {
    surnames: Vec<String>,
    compound_surnames: Vec<String>,
    not_names: Vec<String>,
    roles: Vec<String>,
    after: Vec<String>,
    before_verbs: Vec<String>,
    not_given: Vec<String>,
    separators: String,
    evidence_pre: usize,
    evidence_post: usize,
}

pub struct ZhNamesPlan {
    surnames: HashSet<char>,
    compounds: HashSet<(char, char)>,
    head_chars: HashSet<char>,
    not_given: HashSet<char>,
    separators: HashSet<char>,
    not_name_buckets: HashMap<char, Vec<(usize, Vec<char>)>>,
    roles_by_len: HashMap<usize, HashSet<Vec<char>>>,
    after_by_len: HashMap<usize, HashSet<Vec<char>>>,
    verbs_by_len: HashMap<usize, HashSet<Vec<char>>>,
    evidence_ac: Option<AhoCorasick>,
    evidence_pre: usize,
    evidence_post: usize,
}

struct ZhScratch {
    chars: Vec<char>,
    cstarts: Vec<u32>,
    windows: Vec<(usize, usize)>,
    merged: Vec<(usize, usize)>,
}

thread_local! {
    static ZH_SCRATCH: RefCell<ZhScratch> = RefCell::new(ZhScratch {
        chars: Vec::new(),
        cstarts: Vec::new(),
        windows: Vec::new(),
        merged: Vec::new(),
    });
}

#[inline]
fn is_han(c: char) -> bool {
    let cp = c as u32;
    (0x3400..=0x4DBF).contains(&cp)
        || (0x4E00..=0x9FFF).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0x20000..=0x3FFFF).contains(&cp)
}

fn word_group(words: &[String]) -> HashMap<usize, HashSet<Vec<char>>> {
    let mut m: HashMap<usize, HashSet<Vec<char>>> = HashMap::new();
    for w in words {
        let cs: Vec<char> = w.chars().collect();
        if cs.is_empty() {
            continue;
        }
        m.entry(cs.len()).or_default().insert(cs);
    }
    m
}

impl ZhNamesPlan {
    pub fn from_json(bytes: &[u8]) -> Result<Self, i32> {
        let cfg: ZhNamesCfg = serde_json::from_slice(bytes).map_err(|_| ERR_CONFIG)?;
        let surnames: HashSet<char> = cfg.surnames.iter().filter_map(|s| s.chars().next()).collect();
        let mut compounds: HashSet<(char, char)> = HashSet::new();
        let mut head_chars: HashSet<char> = surnames.clone();
        for s in &cfg.compound_surnames {
            let mut it = s.chars();
            if let (Some(a), Some(b)) = (it.next(), it.next()) {
                compounds.insert((a, b));
                head_chars.insert(a);
            }
        }

        let mut buckets_raw: HashMap<char, Vec<Vec<char>>> = HashMap::new();
        for w in &cfg.not_names {
            let cs: Vec<char> = w.chars().collect();
            if cs.is_empty() {
                continue;
            }
            buckets_raw.entry(cs[0]).or_default().push(cs);
        }
        let mut not_name_buckets: HashMap<char, Vec<(usize, Vec<char>)>> = HashMap::new();
        for (k, v) in buckets_raw {
            let mut lst: Vec<(usize, Vec<char>)> = v.into_iter().map(|cs| (cs.len(), cs)).collect();
            lst.sort_by(|a, b| b.0.cmp(&a.0));
            not_name_buckets.insert(k, lst);
        }

        let not_given: HashSet<char> = cfg.not_given.iter().filter_map(|s| s.chars().next()).collect();
        let separators: HashSet<char> = cfg.separators.chars().collect();
        let roles_by_len = word_group(&cfg.roles);
        let after_by_len = word_group(&cfg.after);
        let verbs_by_len = word_group(&cfg.before_verbs);

        let mut ev_set: BTreeSet<String> = BTreeSet::new();
        for list in [&cfg.roles, &cfg.after, &cfg.before_verbs] {
            for w in list {
                if !w.is_empty() {
                    ev_set.insert(w.clone());
                }
            }
        }
        let ev_patterns: Vec<String> = ev_set.into_iter().collect();
        let evidence_ac = if ev_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .build(&ev_patterns)
                    .map_err(|_| ERR_CONFIG)?,
            )
        };

        Ok(Self {
            surnames,
            compounds,
            head_chars,
            not_given,
            separators,
            not_name_buckets,
            roles_by_len,
            after_by_len,
            verbs_by_len,
            evidence_ac,
            evidence_pre: cfg.evidence_pre,
            evidence_post: cfg.evidence_post,
        })
    }
}

#[inline]
fn trim_separators(text: &[char], end: usize, limit: usize, seps: &HashSet<char>) -> usize {
    let mut j = end.min(text.len());
    let mut skipped = 0usize;
    while j > 0 && skipped < limit && seps.contains(&text[j - 1]) {
        j -= 1;
        skipped += 1;
    }
    j
}

fn tail_hits(text: &[char], h_start: usize, h_end: usize, groups: &HashMap<usize, HashSet<Vec<char>>>) -> bool {
    if h_end <= h_start {
        return false;
    }
    let hlen = h_end - h_start;
    for (&ln, set) in groups.iter() {
        if ln <= hlen && set.contains(&text[h_end - ln..h_end]) {
            return true;
        }
    }
    false
}

#[inline]
fn surname_len_at(text: &[char], i: usize, surnames: &HashSet<char>, compounds: &HashSet<(char, char)>) -> usize {
    if i + 2 <= text.len() && compounds.contains(&(text[i], text[i + 1])) {
        return 2;
    }
    if i < text.len() && surnames.contains(&text[i]) {
        return 1;
    }
    0
}

#[inline]
fn given_len_ok(text: &[char], gs: usize, ge: usize, not_given: &HashSet<char>) -> bool {
    if gs >= ge || ge - gs > 2 || ge > text.len() {
        return false;
    }
    for &c in &text[gs..ge] {
        if !is_han(c) || not_given.contains(&c) {
            return false;
        }
    }
    true
}

#[inline]
fn has_role_before(plan: &ZhNamesPlan, text: &[char], start: usize) -> bool {
    let je = trim_separators(text, start, 4, &plan.separators);
    let hs = start.saturating_sub(8);
    tail_hits(text, hs, je, &plan.roles_by_len)
}

#[inline]
fn has_title_after(plan: &ZhNamesPlan, text: &[char], end: usize) -> bool {
    let tail_end = text.len().min(end.saturating_add(5));
    let mut s = end.min(text.len());
    while s < tail_end && plan.separators.contains(&text[s]) {
        s += 1;
    }
    for (&ln, set) in plan.after_by_len.iter() {
        if s + ln <= tail_end && set.contains(&text[s..s + ln]) {
            return true;
        }
    }
    false
}

#[inline]
fn has_verb_before(plan: &ZhNamesPlan, text: &[char], start: usize) -> bool {
    let je = trim_separators(text, start, 2, &plan.separators);
    let hs = start.saturating_sub(5);
    tail_hits(text, hs, je, &plan.verbs_by_len)
}

pub fn find_names(plan: &ZhNamesPlan, text_bytes: &[u8]) -> Result<Vec<u8>, i32> {
    // 纯 ASCII 不含汉字，直接返回空（零分配）
    if text_bytes.is_ascii() || text_bytes.is_empty() {
        return Ok(Vec::new());
    }
    if text_bytes.len() >= (u32::MAX as usize) {
        return Err(ERR_CONFIG);
    }
    let s = std::str::from_utf8(text_bytes).map_err(|_| ERR_INVALID_UTF8)?;
    if s.chars().take(2).count() < 2 || !s.chars().any(is_han) {
        return Ok(Vec::new());
    }
    let ac = match &plan.evidence_ac {
        Some(a) => a,
        None => return Ok(Vec::new()),
    };

    let compute = |sc: &mut ZhScratch| -> Vec<u8> {
        sc.chars.clear();
        sc.cstarts.clear();
        sc.windows.clear();
        sc.merged.clear();

        for (byte_i, ch) in s.char_indices() {
            sc.cstarts.push(byte_i as u32);
            sc.chars.push(ch);
        }
        sc.cstarts.push(text_bytes.len() as u32);
        let text = &sc.chars[..];
        let n = text.len();

        for m in ac.find_overlapping_iter(text_bytes) {
            let bs = m.start();
            let be = m.end();
            let bs32 = bs as u32;
            let be32 = be as u32;
            let cs = match sc.cstarts.binary_search(&bs32) {
                Ok(idx) => idx,
                Err(idx) => idx,
            };
            let ce = match sc.cstarts.binary_search(&be32) {
                Ok(idx) => idx,
                Err(idx) => idx,
            };
            let lo = cs.saturating_sub(plan.evidence_pre);
            let hi = n.min(ce.saturating_add(plan.evidence_post));
            if lo < hi {
                sc.windows.push((lo, hi));
            }
        }
        if sc.windows.is_empty() {
            return Vec::new();
        }

        sc.windows.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        for &(lo, hi) in sc.windows.iter() {
            if let Some(last) = sc.merged.last_mut() {
                if lo <= last.1 {
                    if hi > last.1 {
                        last.1 = hi;
                    }
                    continue;
                }
            }
            sc.merged.push((lo, hi));
        }

        // 直接按合并后的不相交证据窗口升序推进游标 i（非姓氏首字跳过且不更新 cursor），
        // 与「排序候选姓氏位置 + marks 过滤」逐位等价，但省去 heads / marks 两个 O(n) 数组。
        let mut out_bytes: Vec<u8> = Vec::with_capacity(4096);
        let mut cursor = 0usize;
        for &(lo, hi) in sc.merged.iter() {
            let mut i = lo.max(cursor);
            while i < hi {
                if !plan.head_chars.contains(&text[i]) {
                    i += 1;
                    continue;
                }
                let slen = surname_len_at(text, i, &plan.surnames, &plan.compounds);
                if slen == 0 {
                    cursor = i + 1;
                    i += 1;
                    continue;
                }
                if let Some(bucket) = plan.not_name_buckets.get(&text[i]) {
                    let mut blocked_len = None;
                    for &(wlen, ref w) in bucket.iter() {
                        if i + wlen <= n && &text[i..i + wlen] == w.as_slice() {
                            blocked_len = Some(wlen);
                            break;
                        }
                    }
                    if let Some(wlen) = blocked_len {
                        cursor = i + wlen;
                        i = cursor;
                        continue;
                    }
                }
                let mut matched_end = None;
                for glen in [2usize, 1usize] {
                    let gs = i + slen;
                    let ge = gs + glen;
                    if ge > n {
                        continue;
                    }
                    if !given_len_ok(text, gs, ge, &plan.not_given) {
                        continue;
                    }
                    if !(has_role_before(plan, text, i)
                        || has_title_after(plan, text, ge)
                        || has_verb_before(plan, text, i))
                    {
                        continue;
                    }
                    matched_end = Some(ge);
                    break;
                }
                if let Some(me) = matched_end {
                    out_bytes.extend_from_slice(&(i as u32).to_le_bytes());
                    out_bytes.extend_from_slice(&(me as u32).to_le_bytes());
                    cursor = me;
                    i = me;
                } else {
                    cursor = i + 1;
                    i += 1;
                }
            }
        }
        out_bytes
    };

    match ZH_SCRATCH.try_with(|cell| {
        if let Ok(mut sc) = cell.try_borrow_mut() {
            let res = compute(&mut sc);
            trim_generic_if_large(&mut sc.chars);
            trim_generic_if_large(&mut sc.cstarts);
            trim_generic_if_large(&mut sc.windows);
            trim_generic_if_large(&mut sc.merged);
            res
        } else {
            let mut local = ZhScratch {
                chars: Vec::new(),
                cstarts: Vec::new(),
                windows: Vec::new(),
                merged: Vec::new(),
            };
            compute(&mut local)
        }
    }) {
        Ok(res) => Ok(res),
        Err(_) => {
            let mut local = ZhScratch {
                chars: Vec::new(),
                cstarts: Vec::new(),
                windows: Vec::new(),
                merged: Vec::new(),
            };
            Ok(compute(&mut local))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_input_returns_empty_without_allocations() {
        let cfg = r#"{
            "surnames":["张","李"],"compound_surnames":["欧阳"],"not_names":["张量"],
            "roles":["客户"],"after":["先生"],"before_verbs":["找"],"not_given":["的"],
            "separators":"：:","evidence_pre":8,"evidence_post":5
        }"#;
        let plan = ZhNamesPlan::from_json(cfg.as_bytes()).unwrap();
        assert!(find_names(&plan, b"client Mr Wang said hello").unwrap().is_empty());
        let out = find_names(&plan, "客户：张三先生反馈了问题".as_bytes()).unwrap();
        assert_eq!(out.len(), 8); // 一对 (s, e)
    }
}
