//! 规则特征预筛：把所有规则的必含子串 marker 编成两棵 Aho 自动机
//! （大小写敏感 + 仅对 ASCII 大小写不敏感），一次扫描返回 `u64` bitmask。
//!
//! 精确性证明要点：
//! 1. 存在性扫描必须用 `MatchKind::Standard` + `find_overlapping_iter`，
//!    因为非重叠 Standard 会让前面命中的短 marker 屏蔽后面重叠位置的 marker
//!    （如 `["ab","bc"]` 扫 `"abc"` 会漏掉 `"bc"`）。
//! 2. 非 CI marker 是大小写敏感的子串判定，UTF-8 自同步编码保证 UTF-8 字节序列匹配
//!    等价于 Python `m in text`（不会发生半字符错位）。
//! 3. CI marker 全是小写 ASCII：对纯 ASCII 文本，ASCII 大小写不敏感匹配与 Python
//!    `m in text.lower()` 100% 等价；若文本含非 ASCII 字节，部分非 ASCII 字符
//!    （如 Kelvin 号 `K`→`k`）lower 后会变成 ASCII，因此把 `ci_nonascii_mask` 置位
//!    交给 Python 对这些 CI 标签补一次精确的 `text.lower()` 检查并取 OR，保证零假阴性。

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::Deserialize;

use crate::{MkPrefilterOut, ERR_CONFIG};

/// 保留 bit 62 作为「文本含 `.lower()` 会产生 ASCII 的非 ASCII 字符」的内部标记位。
/// 只有这类字符（如 Kelvin K→k、U+0130 İ→i̇）才可能让 Python `m in text.lower()`
/// 命中原本字节里不存在的 ASCII marker；普通中文/emoji 完全不触发 `.lower()` 复核。
const SPECIAL_FOLD_BIT: u64 = 1u64 << 62;

#[derive(Debug, Deserialize)]
struct PrefilterLabelCfg {
    bit: u32,
    markers: Vec<String>,
    ci: bool,
}

#[derive(Debug, Deserialize)]
struct PrefilterCfg {
    labels: Vec<PrefilterLabelCfg>,
}

pub struct PrefilterPlan {
    sens_ac: Option<AhoCorasick>,
    sens_bits: Vec<u64>,
    sens_full_mask: u64,
    ci_ac: Option<AhoCorasick>,
    ci_bits: Vec<u64>,
    ci_full_mask: u64,
}

impl PrefilterPlan {
    pub fn from_json(bytes: &[u8]) -> Result<Self, i32> {
        let cfg: PrefilterCfg = serde_json::from_slice(bytes).map_err(|_| ERR_CONFIG)?;
        let mut sens_patterns: Vec<String> = Vec::new();
        let mut sens_bits: Vec<u64> = Vec::new();
        let mut ci_patterns: Vec<String> = Vec::new();
        let mut ci_bits: Vec<u64> = Vec::new();
        let mut sens_full_mask = 0u64;
        let mut ci_full_mask = 0u64;

        for entry in cfg.labels {
            if entry.bit >= 62 {
                return Err(ERR_CONFIG);
            }
            let b = 1u64 << entry.bit;
            for m in entry.markers {
                if m.is_empty() {
                    continue;
                }
                if entry.ci {
                    // CI marker 期望小写 ASCII；若不是纯 ASCII，Python 回退更稳，这里报错由调用方回退
                    if !m.is_ascii() {
                        return Err(ERR_CONFIG);
                    }
                    let low = m.to_ascii_lowercase();
                    ci_patterns.push(low);
                    ci_bits.push(b);
                    ci_full_mask |= b;
                } else {
                    sens_patterns.push(m);
                    sens_bits.push(b);
                    sens_full_mask |= b;
                }
            }
        }

        // 按 Rust 自身 Unicode 表枚举 `.lower()` 含 ASCII 的非 ASCII 字符，
        // 与 Python `str.lower()` 的同集合契约由差分测试在全码点范围核验。
        let mut special_fold_patterns: Vec<Vec<u8>> = Vec::new();
        for cp in 0x80u32..0x11_0000u32 {
            if let Some(c) = char::from_u32(cp) {
                if c.to_lowercase().any(|lc| lc.is_ascii()) {
                    let mut buf = [0u8; 4];
                    special_fold_patterns.push(c.encode_utf8(&mut buf).as_bytes().to_vec());
                }
            }
        }
        for pat in special_fold_patterns {
            ci_patterns.push(String::from_utf8(pat).map_err(|_| ERR_CONFIG)?);
            ci_bits.push(SPECIAL_FOLD_BIT);
        }

        let sens_ac = if sens_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .build(&sens_patterns)
                    .map_err(|_| ERR_CONFIG)?,
            )
        };
        let ci_ac = if ci_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .ascii_case_insensitive(true)
                    .build(&ci_patterns)
                    .map_err(|_| ERR_CONFIG)?,
            )
        };

        Ok(Self {
            sens_ac,
            sens_bits,
            sens_full_mask,
            ci_ac,
            ci_bits,
            ci_full_mask,
        })
    }
}

pub fn prefilter_bits(plan: &PrefilterPlan, text: &[u8]) -> MkPrefilterOut {
    let mut sens_found = 0u64;
    if let Some(ac) = &plan.sens_ac {
        for m in ac.find_overlapping_iter(text) {
            let idx = m.pattern().as_usize();
            if idx < plan.sens_bits.len() {
                sens_found |= plan.sens_bits[idx];
                if sens_found == plan.sens_full_mask {
                    break;
                }
            }
        }
    }

    let mut ci_found = 0u64;
    let mut special_found = false;
    if let Some(ac) = &plan.ci_ac {
        for m in ac.find_overlapping_iter(text) {
            let idx = m.pattern().as_usize();
            if idx < plan.ci_bits.len() {
                let b = plan.ci_bits[idx];
                if b == SPECIAL_FOLD_BIT {
                    special_found = true;
                } else {
                    ci_found |= b;
                }
            }
        }
    }

    let ci_nonascii_mask = if special_found && plan.ci_full_mask != 0 {
        plan.ci_full_mask
    } else {
        0
    };

    MkPrefilterOut {
        mask: sens_found | ci_found,
        ci_nonascii_mask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_markers_are_not_suppressed() {
        let cfg = br#"{"labels":[{"bit":0,"markers":["ab","bc"],"ci":false},{"bit":1,"markers":["fe8"],"ci":true}]}"#;
        let plan = PrefilterPlan::from_json(cfg).unwrap();
        let out = prefilter_bits(&plan, b"abc");
        assert_ne!(out.mask & 1, 0, "bc 与 ab 重叠时也不能漏报 bc");
        assert_eq!(out.ci_nonascii_mask, 0);

        let ci_out = prefilter_bits(&plan, b"FE8::1");
        assert_ne!(ci_out.mask & 2, 0);
        assert_eq!(ci_out.ci_nonascii_mask, 0);

        let non_ascii_plain = prefilter_bits(&plan, "中文内容普通汉字".as_bytes());
        assert_eq!(non_ascii_plain.ci_nonascii_mask, 0, "普通中文不再触发全量 lower 复核");
        let kelvin = prefilter_bits(&plan, "aKb".as_bytes());
        assert_eq!(kelvin.ci_nonascii_mask, 2, "Kelvin 号 lower→k 必须触发复核");
        let dotted_i = prefilter_bits(&plan, "aİb".as_bytes());
        assert_eq!(dotted_i.ci_nonascii_mask, 2, "U+0130 lower 含 ASCII i 必须触发复核");
        let clean_fe8 = prefilter_bits(&plan, "fe8".as_bytes());
        assert_eq!(clean_fe8.mask & 2, 2);
        assert_eq!(clean_fe8.ci_nonascii_mask, 0);
    }
}
