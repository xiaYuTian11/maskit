//! 已知值（known）Aho 扫描与 sent 定向复核内核。
//!
//! 与 Python `_known_lookup_spans` 的逐字等价关系：
//! - Python 对每个 needle 从 `start=0` 循环 `i = text.find(orig, start)`，每次先把
//!   `start = i + len(orig)`，再检查覆盖开关与左右 ASCII 标识符边界。
//!   这里用 `find_overlapping_iter` 拿到所有原始命中（含重叠），对每个 pattern
//!   用 `next_start[pid]` 维护 `start` 游标：**先判断 `bs >= next_start[pid]`，
//!   然后立刻推进 `next_start[pid] = be`，再做边界与覆盖开关检查** —— 顺序与 Python 一致。
//! - 随后 Python 收集 `(i, j)`，按 `(start, -(end-start))` 排序后贪心接受 `s >= cursor`。
//!   这里收集字节坐标 `(bs, be, pid)` 做同样的排序与 `bs >= cursor_byte` 贪心，
//!   最后一次性顺序扫描把字节偏移换算成 Python `str` 的字符索引（非 continuation 字节计数）。
//! - 4-gram 位图在 Python 里只是「不可能出现」的负向预筛（false positive 不影响结果），
//!   Rust 直接精确扫描，输出集合与位图完全一致。

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::HashSet;

use crate::{
    is_ascii_word_byte, trim_generic_if_large, ERR_CONFIG, ERR_INVALID_UTF8,
};

#[derive(Debug, Deserialize)]
struct KnownCfg {
    origs: Vec<String>,
    labels: Vec<String>,
}

struct KnownEntry {
    label: String,
}

pub struct KnownPlan {
    ac: Option<AhoCorasick>,
    entries: Vec<KnownEntry>,
}

#[derive(Debug, Deserialize)]
struct PendingCfg {
    origs: Vec<String>,
    seqs: Vec<u64>,
}

pub struct PendingPlan {
    ac: Option<AhoCorasick>,
    seqs: Vec<u64>,
}

struct KnownScratch {
    next_start: Vec<u64>,
    cands: Vec<(usize, usize, u32)>,
}

thread_local! {
    static KNOWN_SCRATCH: RefCell<KnownScratch> = RefCell::new(KnownScratch {
        next_start: Vec::new(),
        cands: Vec::new(),
    });
    static PENDING_SCRATCH: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

impl KnownPlan {
    pub fn from_json(bytes: &[u8]) -> Result<Self, i32> {
        let cfg: KnownCfg = serde_json::from_slice(bytes).map_err(|_| ERR_CONFIG)?;
        if cfg.origs.len() != cfg.labels.len() {
            return Err(ERR_CONFIG);
        }
        let mut patterns: Vec<String> = Vec::with_capacity(cfg.origs.len());
        let mut entries: Vec<KnownEntry> = Vec::with_capacity(cfg.origs.len());
        for (orig, label) in cfg.origs.into_iter().zip(cfg.labels.into_iter()) {
            if orig.is_empty() {
                continue;
            }
            patterns.push(orig);
            entries.push(KnownEntry { label });
        }
        let ac = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .build(&patterns)
                    .map_err(|_| ERR_CONFIG)?,
            )
        };
        Ok(Self { ac, entries })
    }
}

impl PendingPlan {
    pub fn from_json(bytes: &[u8]) -> Result<Self, i32> {
        let cfg: PendingCfg = serde_json::from_slice(bytes).map_err(|_| ERR_CONFIG)?;
        if cfg.origs.len() != cfg.seqs.len() {
            return Err(ERR_CONFIG);
        }
        let mut patterns: Vec<String> = Vec::new();
        let mut seqs: Vec<u64> = Vec::new();
        for (o, s) in cfg.origs.into_iter().zip(cfg.seqs.into_iter()) {
            if o.is_empty() {
                continue;
            }
            patterns.push(o);
            seqs.push(s);
        }
        let ac = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .build(&patterns)
                    .map_err(|_| ERR_CONFIG)?,
            )
        };
        Ok(Self { ac, seqs })
    }
}

fn run_known_scan(
    plan: &KnownPlan,
    ac: &AhoCorasick,
    disabled: &HashSet<&str>,
    text: &[u8],
    scratch: &mut KnownScratch,
) -> Vec<u8> {
    let KnownScratch { next_start, cands } = scratch;
    next_start.clear();
    next_start.resize(plan.entries.len(), 0);
    cands.clear();

    for m in ac.find_overlapping_iter(text) {
        let pid = m.pattern().as_usize();
        if pid >= plan.entries.len() {
            continue;
        }
        let bs = m.start();
        let be = m.end();
        if (bs as u64) < next_start[pid] {
            continue;
        }
        next_start[pid] = be as u64;

        if bs > 0 && is_ascii_word_byte(text[bs - 1]) {
            continue;
        }
        if be < text.len() && is_ascii_word_byte(text[be]) {
            continue;
        }
        let label = plan.entries[pid].label.as_str();
        if disabled.contains(label) {
            continue;
        }
        cands.push((bs, be, pid as u32));
    }

    if cands.is_empty() {
        return Vec::new();
    }

    cands.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| (b.1 - b.0).cmp(&(a.1 - a.0))));

    let mut out_bytes = Vec::with_capacity(cands.len() * 12);
    let mut cursor_byte = 0usize;
    let mut scan_byte = 0usize;
    let mut char_pos = 0u32;
    for &(bs, be, pid) in cands.iter() {
        if bs < cursor_byte {
            continue;
        }
        while scan_byte < bs {
            if text[scan_byte] & 0xC0 != 0x80 {
                char_pos += 1;
            }
            scan_byte += 1;
        }
        let s_char = char_pos;
        while scan_byte < be {
            if text[scan_byte] & 0xC0 != 0x80 {
                char_pos += 1;
            }
            scan_byte += 1;
        }
        let e_char = char_pos;
        cursor_byte = be;
        out_bytes.extend_from_slice(&s_char.to_le_bytes());
        out_bytes.extend_from_slice(&e_char.to_le_bytes());
        out_bytes.extend_from_slice(&pid.to_le_bytes());
    }
    out_bytes
}

pub fn known_scan(plan: &KnownPlan, text: &[u8], disabled_bytes: &[u8]) -> Result<Vec<u8>, i32> {
    let disabled_vec: Vec<String> = if disabled_bytes.is_empty() {
        Vec::new()
    } else {
        serde_json::from_slice(disabled_bytes).map_err(|_| ERR_CONFIG)?
    };
    let disabled: HashSet<&str> = disabled_vec.iter().map(|s| s.as_str()).collect();

    // 非 UTF-8（如 surrogatepass 编码出的孤代理）直接报错让 Python 走纯 Python 路径。
    if std::str::from_utf8(text).is_err() {
        return Err(ERR_INVALID_UTF8);
    }
    let ac = match &plan.ac {
        Some(a) => a,
        None => return Ok(Vec::new()),
    };
    if plan.entries.is_empty() {
        return Ok(Vec::new());
    }

    match KNOWN_SCRATCH.try_with(|cell| {
        if let Ok(mut s) = cell.try_borrow_mut() {
            let res = run_known_scan(plan, ac, &disabled, text, &mut s);
            trim_generic_if_large(&mut s.next_start);
            trim_generic_if_large(&mut s.cands);
            res
        } else {
            let mut local = KnownScratch { next_start: Vec::new(), cands: Vec::new() };
            run_known_scan(plan, ac, &disabled, text, &mut local)
        }
    }) {
        Ok(res) => Ok(res),
        Err(_) => {
            let mut local = KnownScratch { next_start: Vec::new(), cands: Vec::new() };
            Ok(run_known_scan(plan, ac, &disabled, text, &mut local))
        }
    }
}

fn char_endpoints_to_bytes(cov_u32: &[u32], text: &[u8]) -> Vec<usize> {
    let n = cov_u32.len();
    // 默认 text.len() 同时覆盖「端点超出字符总数」的钳制语义（原 cstarts 末尾哨兵 text.len()）。
    let mut byte_ep = vec![text.len(); n];
    if text.is_ascii() {
        for i in 0..n {
            byte_ep[i] = (cov_u32[i] as usize).min(text.len());
        }
        return byte_ep;
    }
    // 非 ASCII：只给 2*K 个区间端点做换算，单趟流式扫描 UTF-8 字节，不分配 O(字符数) 的位置表。
    let mut order: Vec<u32> = (0..n).map(|i| i as u32).collect();
    order.sort_unstable_by_key(|&idx| cov_u32[idx as usize]);
    let mut j = 0usize;
    let mut cpos = 0usize;
    for (b_idx, &b) in text.iter().enumerate() {
        if b & 0xC0 != 0x80 {
            while j < n && (cov_u32[order[j] as usize] as usize) <= cpos {
                byte_ep[order[j] as usize] = b_idx;
                j += 1;
            }
            cpos += 1;
        }
    }
    byte_ep
}

fn build_merged_cov_bytes(cov_u32: &[u32], text: &[u8]) -> Vec<(usize, usize)> {
    let byte_ep = char_endpoints_to_bytes(cov_u32, text);
    let mut pairs: Vec<(usize, usize)> = Vec::with_capacity(cov_u32.len() / 2);
    let mut i = 0;
    while i + 1 < cov_u32.len() {
        let s = byte_ep[i];
        let e = byte_ep[i + 1];
        if s < e {
            pairs.push((s, e));
        }
        i += 2;
    }
    pairs.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(pairs.len());
    for (s, e) in pairs {
        if let Some(last) = merged.last_mut() {
            // 只有严格重叠（s < last.1）才能合并；首尾相接（s == last.1）若合并，
            // 会把跨接点的区间（如 [4,6] 跨 [2,5] 与 [5,8]）误判为已覆盖。
            if s < last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

fn cov_contains(merged: &[(usize, usize)], bs: usize, be: usize) -> bool {
    // 二分找最大的 start <= bs 的区间
    let mut lo = 0usize;
    let mut hi = merged.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        if merged[mid].0 <= bs {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo > 0 {
        let (s0, e0) = merged[lo - 1];
        if s0 <= bs && be <= e0 {
            return true;
        }
    }
    false
}

pub fn pending_has_uncovered(
    plan: &PendingPlan,
    text: &[u8],
    min_seq: u64,
    cov_u32: &[u32],
    pos_budget: u32,
) -> Result<bool, i32> {
    if cov_u32.len() % 2 != 0 {
        return Err(ERR_CONFIG);
    }
    let ac = match &plan.ac {
        Some(a) => a,
        None => return Ok(false),
    };
    if std::str::from_utf8(text).is_err() {
        return Err(ERR_INVALID_UTF8);
    }

    let run = |next_start: &mut Vec<u64>| -> bool {
        let mut budget = pos_budget;
        next_start.clear();
        next_start.resize(plan.seqs.len(), 0);
        let mut merged_cov: Option<Vec<(usize, usize)>> = None;
        for m in ac.find_overlapping_iter(text) {
            let pid = m.pattern().as_usize();
            if pid >= plan.seqs.len() {
                continue;
            }
            let bs = m.start();
            let be = m.end();
            if (bs as u64) < next_start[pid] {
                continue;
            }
            next_start[pid] = be as u64;
            if plan.seqs[pid] <= min_seq {
                continue;
            }
            if bs > 0 && is_ascii_word_byte(text[bs - 1]) {
                continue;
            }
            if be < text.len() && is_ascii_word_byte(text[be]) {
                continue;
            }
            let merged = merged_cov.get_or_insert_with(|| build_merged_cov_bytes(cov_u32, text));
            if !cov_contains(merged, bs, be) {
                return true;
            }
            if budget <= 1 {
                return true;
            }
            budget -= 1;
        }
        false
    };

    match PENDING_SCRATCH.try_with(|cell| {
        if let Ok(mut ns) = cell.try_borrow_mut() {
            let r = run(&mut ns);
            trim_generic_if_large(&mut ns);
            r
        } else {
            let mut local = Vec::new();
            run(&mut local)
        }
    }) {
        Ok(r) => Ok(r),
        Err(_) => {
            let mut local = Vec::new();
            Ok(run(&mut local))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_nonoverlap_and_boundary_match_python_rules() {
        let cfg = br#"{"origs":["ab-cd-ef","abc","testval"],"labels":["TERM","TERM","TERM"]}"#;
        let plan = KnownPlan::from_json(cfg).unwrap();
        // "xabc" 左边界是 x（ASCII alnum）-> 不遮；"[abc]" 左右非标识符 -> 遮
        // "ab-cd-ef" 中间自重叠不重复产生
        let text = "xabc [abc] ab-cd-ef testval";
        let out = known_scan(&plan, text.as_bytes(), b"[]").unwrap();
        assert_eq!(out.len(), 3 * 12);
        let vals: Vec<u32> = out
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        // 三个命中，entry pid 依次对应 orig 顺序（1=abc, 0=ab-cd-ef, 2=testval）
        assert_eq!(vals[2], 1);
        assert_eq!(vals[5], 0);
        assert_eq!(vals[8], 2);
        // disabled 生效
        let dis = serde_json::to_vec(&vec!["TERM"]).unwrap();
        assert!(known_scan(&plan, text.as_bytes(), &dis).unwrap().is_empty());
    }

    #[test]
    fn pending_uncovered_respects_watermark_boundary_and_covering() {
        let cfg = br#"{"origs":["secretval"],"seqs":[5]}"#;
        let plan = PendingPlan::from_json(cfg).unwrap();
        let text = "a secretval b xsecretvaly";
        // min_seq=5 不查 -> false
        assert!(!pending_has_uncovered(&plan, text.as_bytes(), 5, &[], 8192).unwrap());
        // min_seq=0 第一处未覆盖 -> true
        assert!(pending_has_uncovered(&plan, text.as_bytes(), 0, &[], 8192).unwrap());
        // covering 覆盖第一处（字符索引 2..11）后，xsecretvaly 因边界被忽略 -> false
        assert!(!pending_has_uncovered(&plan, text.as_bytes(), 0, &[2, 11], 8192).unwrap());
        // 覆盖不完整 -> true
        assert!(pending_has_uncovered(&plan, text.as_bytes(), 0, &[2, 8], 8192).unwrap());
        // budget=0（对应 Python 首次 covered 后 budget-=1 <=0） -> true
        assert!(pending_has_uncovered(&plan, text.as_bytes(), 0, &[2, 11], 0).unwrap());
    }
}

