"""中文姓名启发层：补 NER 的漏检、剔 NER 的过检。

## 为什么需要这一层

`ner_engine` 是概率模型，两类错都真实存在（2026-10-25 隔离实例实测）：

- **漏检**：`客户某甲` / `联系人：某乙` / `我叫某丙` 这类「角色词 + 姓名」
  的固定句式，模型经常只标出一部分或干脆漏掉；
- **过检**：`张开的括号` / `王国的军队` —— 姓氏字开头的普通词被当成姓名。

参照 magpie `internal/redact/zhname.go`：用**纯 stdlib 的规则层**双向修正。
它是 NER 的**后处理**，不是独立检测器——关掉 NER 时不跑（否则等于给用户一个
他没开的检测面）。

## 判据（三条同时成立才算姓名）

1. **形态**：常见姓氏（单字或复姓） + 1~2 个字的名；
2. **上下文证据**（至少一条）：
   - 前面是角色词（`客户` / `联系人` / `作者` / `我叫` …）；
   - 后面是称谓或动词（`先生` / `女士` / `说` / `反馈` …）；
   - 前面是「给 / 找 / 问 / 让」这类**双字动词**（单字太弱，会把 `给力` 也算上）；
3. **不在反例词表里**（`张量` / `高度` / `程序` / `方法` … 这些以姓氏字开头的普通词）。

第 3 条优先于第 1、2 条：反例词即使被角色词包着也不算（`客户高度认可` 里的
`高度` 不是人名）。

## 为什么不用「前后是汉字」这种弱判据

那会把任意两字词都标成人名。宁可少补几个，也不能把普通文本大面积打码——
用户看到满屏占位符会直接关掉整个功能。
"""
from __future__ import annotations

import json
import re
import threading
import unicodedata

try:
    import native_core as _native_core
except Exception:  # pragma: no cover - 缺原生库时纯 Python 路径
    _native_core = None

# 常见单字姓（按使用频率粗排，不追求全量——漏掉的姓由 NER 自己兜）。
ZH_SURNAMES = (
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋"
    "蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付傅方白邹孟熊秦邱江尹薛"
    "闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤常温康施文牛樊葛邢安齐易乔伍"
    "庞颜倪庄聂章鲁岳翟殷詹申欧耿关兰焦俞左柳甘祝包宁尚符舒阮柯纪梅童凌毕单季裴霍"
    "涂成苗谷盛曲翁冉骆蓝路游辛靳管柴蒙鲍华喻祁蒲房滕屈饶解牟艾尤阳时穆农司卓古吉"
    "缪简车项连芦麦褚娄窦戚岑景党宫费卜冷晏席卫米柏宗瞿桂全佟应臧闵苟邬边卞姬师仇"
    "栾隋商刁沙荣巫寇桑郎甄丛仲虞敖巩佘池查麻苑迟邝"
)

# 复姓
ZH_COMPOUND_SURNAMES = (
    "欧阳", "司马", "上官", "诸葛", "东方", "皇甫", "尉迟", "公孙", "慕容", "令狐",
    "司徒", "夏侯", "长孙", "宇文", "轩辕", "端木", "独孤", "南宫", "西门", "钟离",
    "呼延", "申屠", "闻人", "澹台", "拓跋", "万俟", "夹谷", "谷梁", "左丘", "东郭",
)

# 反例词表：以姓氏字开头但是普通词。**优先于**姓氏规则。
ZH_NOT_NAMES = frozenset({
    # 高频技术/日常词
    "张量", "张开", "张贴", "张力", "高度", "高效", "高级", "高速", "高亮", "高手",
    "高兴", "高压", "高温", "王国", "王者", "王牌", "黄河", "黄色", "黄金", "方法",
    "方向", "方式", "方案", "方便", "方面", "方程", "程序", "程度", "温度", "白色",
    "金额", "金融", "金牌", "江湖", "石头", "马上", "周期", "周末", "周围", "周边",
    "周报", "文件", "文本", "文档", "文字", "文章", "文化", "余额", "安全", "安装",
    "安排", "安心", "钱包", "叶子", "毛病", "万一", "雷达", "宋体", "常量", "常用",
    "常见", "向量", "向上", "全部", "全局", "全面", "史上", "易用", "时间", "时候",
    "明天", "明确", "明白", "任何", "任务", "任意", "华为", "管理", "简单", "简介",
    "范围", "许多", "许可", "包括", "包含", "关于", "关系", "关闭", "连接", "成功",
    "成为", "应用", "应该", "单位", "单元", "单独", "司机", "车辆", "车子", "路径",
    "路由", "林业", "龙头", "柏林", "米饭", "宁可", "师傅", "老师", "老板", "老婆",
    "老公", "老家", "小时", "小心", "小说", "小姐", "小孩", "小组", "周一", "周二",
    "周三", "周四", "周五", "周六", "周日", "周天", "句号", "史前", "温暖", "康复",
    # 行政/地名（会被 GPE 类规则处理，不该进 NAME）
    "中国", "北京", "上海", "广东", "深圳", "杭州", "江苏", "浙江",
})

# 反例词按**首字**分桶（性能关键，2026-10-25 实测）：
# 原实现每个候选位置都 `text.startswith(w)` 遍历全部 138 个反例词，姓氏字密集的
# 文本实测 **10.6 µs/字符**（1MB ≈ 8.6 秒）——那是热路径上的 DoS 面。
# 按首字分桶后，每个位置只检查同首字的几个词（平均 2~3 个）。
# 桶内按**长度降序**：长词优先匹配（`王国的军队` 要先于 `王国`）。
_ZH_NOT_NAMES_BY_HEAD = {}


# 姓氏首字的正则字符类（候选位扫描用，2026-11-02）。
# 由 ZH_SURNAMES / ZH_COMPOUND_SURNAMES 派生，**不手写**——手写一份必然与姓氏表
# 漂移（加了姓忘了同步，那批人的名字就永远扫不到）。
_SURNAME_HEAD_RX = re.compile(
    "[" + "".join(sorted({c for c in ZH_SURNAMES}
                         | {s[0] for s in ZH_COMPOUND_SURNAMES if s})) + "]")


# 证据词正则（正向预筛用，2026-11-02）：角色词/称谓/前置动词的**并集**。
#
# 为什么要它：候选位扫描（`_SURNAME_HEAD_RX`）对真实正文仍然偏密——常见词汇
# 里天然含姓氏字（`文字` 的「文」、`信息` 的「信」、`方法` 的「方」都是单姓），
# 实测 1.32MB 正文有 10 万个候选位，逐个跑反例词桶 + 名长 + 三条上下文证据要
# **648ms**，仍然太慢。
#
# 但姓名**必然**带上下文证据（否则我们不认定它是姓名）——所以反过来做：
# 先用一条正则定位所有证据词出现的位置（C 引擎扫全文，一次搞定），
# 然后**只在这些位置的邻域**里找姓氏首字。候选位从「每个姓氏字」降到
# 「每个证据词附近几个字」，实测 1.32MB 正文从 648ms 降到 ~10ms 量级。
#
# 语义**完全等价**：原来的判据是 `_has_role_before or _has_title_after or
# _has_verb_before`，三者都是「附近有证据词」。正向预筛只是把「先枚举姓名再
# 查证据」换成「先枚举证据再查姓名」，两边覆盖同一个集合（证据词窗口与原来的
# 8/5 字窗口对齐，见 `_EVIDENCE_WINDOW_BEFORE/AFTER`）。
_EVIDENCE_WINDOW_BEFORE = 8   # 与 `_has_role_before` 的窗口一致
_EVIDENCE_WINDOW_AFTER = 5    # 与 `_has_title_after` 的窗口一致


def _evidence_rx():
    """证据词并集正则（惰性构建一次：词表是模块级常量）。

    用 `re.escape` 逐个转义后拼接，**不用 `\\b`**（中文没有词边界）。
    按长度降序排列：正则 alternation 是「先匹配先得」，长词优先避免
    `联系人` 被 `人` 抢先匹配（后者虽然也在表里，但匹配位置不同会影响窗口）。

    空表时返回一个**永不匹配**的正则：那样 `cand` 会为空 → `find_names` 直接返回空。
    这与「没有证据词就没有可证实的姓名」语义一致（三判据之一必然成立）。
    """
    rx = _EVIDENCE_RX_CACHE[0]
    if rx is not None:
        return rx
    words = sorted(set(ZH_ROLES) | set(ZH_AFTER) | set(ZH_BEFORE_VERBS),
                   key=len, reverse=True)
    if not words:
        # `(?!)` 是「永不成立」的断言，且必须是**正则本体**，不能带注释文本。
        rx = re.compile(r"(?!) ")
        _EVIDENCE_RX_CACHE[0] = rx
        return rx
    rx = re.compile("|".join(re.escape(w) for w in words))
    _EVIDENCE_RX_CACHE[0] = rx
    return rx


_EVIDENCE_RX_CACHE = [None]


def _not_name_buckets():
    """反例词分桶（惰性构建一次；词表是模块级常量，不会变）。"""
    buckets = _ZH_NOT_NAMES_BY_HEAD
    if buckets:
        return buckets
    for w in ZH_NOT_NAMES:
        if not w:
            continue
        buckets.setdefault(w[0], []).append(w)
    for v in buckets.values():
        v.sort(key=len, reverse=True)
    return buckets


# 角色词：出现在姓名**之前**，说明后面是人。
#
# 必须同时收录「角色 + 是」（`提交者是欧阳娜娜`）：这是中文里最常见的句式，
# 只收 `提交者` 而句式写的是 `提交者是` 时，`endswith` 会失配（实测漏检）。
# 加 `是` 不会引入误报：`提交者是` 后面跟的必是受事（人或物），而姓氏规则与
# 名用字判据会把「物」挡掉。
#
# **分两档（2026-11-04，真机驱动）**：
#   · 强：本身只用于指人（`客户` / `联系人` / `我叫` …）；
#   · 弱：技术文案里同样高频（`签名` / `通知` / `介绍` / `推荐` / `致`）——
#     它们既能是「角色词 + 人名」（`签名：某甲`），也能是普通动宾（`改签名时…`）。
#     实测 `改签名{{token}}同步` 里的 `签名` 把普通词判成了姓名。
# 弱证据只在**两条同时成立**时才被 `has_strong_context` 采纳。
ZH_ROLES_STRONG = (
    "客户", "联系人", "作者", "提交者", "审核人", "审批人", "负责人", "经办人",
    "收件人", "发件人", "收货人", "申请人", "报告人", "同事", "姓名", "名字",
    "我叫", "他叫", "她叫", "名叫", "叫做", "尊敬的", "亲爱的", "转告", "抄送",
    # 「角色 + 是」形态
    "提交者是", "审核人是", "负责人是", "作者是", "客户是", "联系人是",
    "申请人是", "经办人是", "收件人是", "发件人是", "报告人是",
    # 表单字段标签（2026-12-15，U5）：合同/工单/开户资料里最常见的写法。
    # 这批词只用于指人，加进来不会让普通技术文案满足"强证据"
    # ——`法定代表人某甲`/`开户名某乙` 原本因为**不在词表**而走进短名降噪，
    # 2~3 字的真名被当误报放行（用户反馈"该遮的没遮"的一类根因）。
    "法定代表人", "法人代表", "法人", "代理人", "委托代理人", "受托人", "委托人",
    "开户名", "户名", "开户人", "填表人", "制表人", "签字人", "签收人", "经手人",
    "收款人", "付款人", "对接人", "承办人", "证明人", "监护人", "紧急联系人",
    "员工姓名", "客户姓名", "用户姓名",
)
ZH_ROLES_WEAK = (
    "署名", "签名", "致", "通知", "推荐", "介绍",
)
# 检出侧（`find_names`）仍用并集：少一条证据就少一个真实姓名，召回优先。
ZH_ROLES = ZH_ROLES_STRONG + ZH_ROLES_WEAK

# 称谓（强证据）：出现在姓名**之后**，几乎只用于指人。
ZH_TITLES = (
    "先生", "女士", "小姐", "老师", "同学", "同志", "经理", "总监", "主任",
    "师傅", "医生", "律师", "教授", "博士", "工程师", "会计",
)

# 后置动词（弱证据）：`某甲说` 是姓名，但技术文案里的 `说明` / `提交` / `反馈` /
# `负责` 同样命中——单靠它不足以证明前面是姓名（2026-11-04 真机：`…回复某词说明…`
# 与 `…有误某词说…` 都满足旧的后置动词判据，于是 2~3 字普通词被成片打码）。
ZH_AFTER_VERBS = (
    "说", "讲", "表示", "认为", "反馈", "提到", "提交", "负责", "告诉",
    "回复", "反馈说", "已读", "收到",
)
# 检出侧仍用并集，理由同上。
ZH_AFTER = ZH_TITLES + ZH_AFTER_VERBS

# 前置双字动词：这些词后面跟的通常是**受事**（人）。
ZH_BEFORE_VERBS = (
    "给", "找", "问", "让", "和", "与", "跟", "叫", "请", "通知", "联系",
    "转给", "交给", "告诉", "麻烦", "谢谢",
)

# 名用字不能是这些（它们是句子继续下去用的虚词/高频字）
ZH_NOT_GIVEN = frozenset(
    "的了在是和与跟同说他她它我你您们这那个不也都就还把被给到对从向为以等及或并而"
    "吗呢吧啊去来有没要会能让请已将再又很更最先后上下里外时年日号发打回写问讲叫找"
    "用做看想知道得地着过之其此每各某该所反表认提负"
)


# 汉字判定缓存（性能关键）：`unicodedata.name()` 每次都要查表并构造字符串，
# 在逐字符循环里是主要开销。CJK 统一表意文字都在 U+3400-9FFF / U+F900-FAFF，
# 直接比码位比查表快一个数量级（实测 10.6 → 1.2 µs/字符）。
def _is_han(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    # CJK 统一表意文字（含扩展 A）+ 兼容表意文字 + 扩展 B 起的高位面
    return (0x3400 <= cp <= 0x4DBF or 0x4E00 <= cp <= 0x9FFF
            or 0xF900 <= cp <= 0xFAFF or 0x20000 <= cp <= 0x3FFFF)


# 汉字/姓氏的**快筛正则**（性能关键，2026-10-25）。
#
# 原实现是 `any(_is_han(c) for c in text)`：纯 Python 逐字符迭代，1MB 英文文本
# 实测 106ms —— 而这段跑在**截断之前**，于是「截断上限 32KB」根本挡不住它。
# 真机长会话请求体 1.9MB，每次脱敏都白付这笔钱。
#
# 换成正则后由 C 引擎扫描，同样的 1MB 只要 ~2ms（50 倍）。判据完全等价：
# 字符类就是 `_is_han` 的码位区间的并集。
_HAN_RX = re.compile("[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff"
                     "\U00020000-\U0003ffff]")


def _surname_len_at(text: str, i: int) -> int:
    """从 `i` 开始能匹配多长的姓氏（2=复姓，1=单姓，0=不是姓）。"""
    two = text[i:i + 2]
    if len(two) == 2 and two in ZH_COMPOUND_SURNAMES:
        return 2
    if text[i:i + 1] and text[i] in ZH_SURNAMES:
        return 1
    return 0


# 角色词与姓名之间可能隔着分隔符（`联系人：某乙` / `客户-陈建国` /
# `作者: 某甲`）。判据必须**跳过紧邻的标点**，否则「联系人：」永远匹配不上
# —— 而带冒号恰恰是最常见的写法（实测漏检）。
_SEPARATORS = frozenset("：:，,。.、；;！!？? \t\u3000-—_|/()（）[]【】<>《》\"'“”‘’")
# `str.lstrip` 要字符串而不是集合：预先拼好，避免每次调用都 join
_SEPARATORS_STR = "".join(sorted(_SEPARATORS))


def _trim_separators(text: str, end: int, *, limit: int = 4) -> int:
    """从 `end` 往前跳过连续的标点/空白，返回新的结束位置（最多跳 limit 个）。"""
    j = end
    skipped = 0
    while j > 0 and skipped < limit and text[j - 1] in _SEPARATORS:
        j -= 1
        skipped += 1
    return j


# 角色词/称谓/动词按**长度**分组（性能关键）：`endswith` 每次都要构造切片并
# 逐个比较，而按长度分组后可以直接取对应长度的尾部切片做集合查找（O(1)）。
# 实测这一项把 `_has_role_before` 从 13ms/2万次降到 2ms/2万次。
def _by_len(words):
    groups = {}
    for w in words:
        groups.setdefault(len(w), set()).add(w)
    return groups


_ZH_ROLES_BY_LEN = _by_len(ZH_ROLES)
_ZH_ROLES_STRONG_BY_LEN = _by_len(ZH_ROLES_STRONG)
_ZH_ROLES_WEAK_BY_LEN = _by_len(ZH_ROLES_WEAK)
_ZH_AFTER_BY_LEN = _by_len(ZH_AFTER)
_ZH_TITLES_BY_LEN = _by_len(ZH_TITLES)
_ZH_AFTER_VERBS_BY_LEN = _by_len(ZH_AFTER_VERBS)
_ZH_VERBS_BY_LEN = _by_len(ZH_BEFORE_VERBS)


def _tail_hits(head: str, groups) -> bool:
    """`head` 的尾部是否命中任一分组里的词（按长度取切片 + 集合查找）。"""
    n = len(head)
    for ln, words in groups.items():
        if ln <= n and head[n - ln:] in words:
            return True
    return False


def _head_hits(tail: str, groups) -> bool:
    """`tail` 的头部是否命中任一分组里的词。"""
    for ln, words in groups.items():
        if tail[:ln] in words:
            return True
    return False


def _has_role_before(text: str, start: int) -> bool:
    """姓名前是否有角色词（窗口 8 字，且允许中间隔着标点）。

    为什么窗口 8 而不是 6：`提交者是` / `尊敬的` 这类 3~4 字角色词 + 1~2 个标点
    就要 6~7 个字符位，6 会临界漏检。
    """
    head = text[max(0, start - 8):_trim_separators(text, start)]
    return _tail_hits(head, _ZH_ROLES_BY_LEN)


def _has_title_after(text: str, end: int) -> bool:
    """姓名后是否有称谓/动词（同样允许中间隔标点：`某甲，先生`）。

    检出侧口径（`find_names` 用它找名字）：称谓与动词都算，召回优先。
    """
    tail = text[end:end + 5]
    stripped = tail.lstrip(_SEPARATORS_STR)
    return _head_hits(stripped, _ZH_AFTER_BY_LEN)


def _has_title_word_after(text: str, end: int) -> bool:
    """姓名后是否紧跟**称谓**（强证据，不含 `说`/`提交` 这类高频动词）。"""
    tail = text[end:end + 5]
    stripped = tail.lstrip(_SEPARATORS_STR)
    return _head_hits(stripped, _ZH_TITLES_BY_LEN)


def _has_verb_word_after(text: str, end: int) -> bool:
    """姓名后是否紧跟后置动词（弱证据，见 `ZH_AFTER_VERBS` 的注释）。"""
    tail = text[end:end + 5]
    stripped = tail.lstrip(_SEPARATORS_STR)
    return _head_hits(stripped, _ZH_AFTER_VERBS_BY_LEN)


def _has_weak_role_as_label(text: str, start: int) -> bool:
    """弱角色词是否以**字段标签**形态出现（`签名：某甲` / `通知: 某甲`）。

    为什么需要（2026-11-04）：`签名`/`署名`/`通知`/`介绍`/`推荐`/`致` 降为弱证据后，
    `签名：某甲` 这种真实表单填写形态会跟着被降噪 —— 那是漏遮一个**真姓名**。

    判据用**分隔符**：标签形态后面必有 `：` / `:` / 空白，而误报的 `改签名时…` 是
    紧邻的汉字串。中文没有词边界，紧邻无法区分（`签名`+`某甲` 与 `签名`+`时怎么`
    形态完全一样），分隔符可以。
    """
    try:
        j = _trim_separators(text, start, limit=2)
        if j >= start:
            return False                      # 紧邻，没有分隔符
        head = text[max(0, j - 8):j]
        return _tail_hits(head, _ZH_ROLES_WEAK_BY_LEN)
    except Exception:
        return False


def _has_verb_before(text: str, start: int) -> bool:
    head = text[max(0, start - 5):_trim_separators(text, start, limit=2)]
    return _tail_hits(head, _ZH_VERBS_BY_LEN)


# 强证据用的前置动词：**只收双字及以上**（如双字的「联系」「转给」「告诉」「麻烦」）。
#
# 为什么排除单字（2026-10-28 真机）：单字动词（「请」「给」「和」）的上下文太泛，
# 普通技术句子的「请……」「给……」就能满足。`has_strong_context` 用它决定要不要
# 掩 2~3 字候选，而误掩会把正文换成占位符（模型据此分析代码必然出错）。
# 双字动词仍覆盖「动词短语 + 受事（人）」这类真实句式。
_ZH_STRONG_VERBS_BY_LEN = {ln: ws for ln, ws in _ZH_VERBS_BY_LEN.items() if ln >= 2}


def _has_strong_verb_before(text: str, start: int) -> bool:
    """实体前 8 字内是否出现**双字**前置动词（不要求紧贴尾部）。

    「请联系甲方某甲」里实体前是「甲方」，只查尾部会漏掉「联系」；而头部子串查找
    不会引入单字动词那类噪声（表里只剩双字词）。
    """
    head = text[max(0, start - 8):_trim_separators(text, start, limit=2)]
    for words in _ZH_STRONG_VERBS_BY_LEN.values():
        for w in words:
            if w in head:
                return True
    return False


def _given_len_ok(text: str, gstart: int, gend: int) -> bool:
    """名的部分是否合法：1~2 字，且不含虚词/句读。"""
    given = text[gstart:gend]
    if not given or len(given) > 2:
        return False
    for ch in given:
        if not _is_han(ch) or ch in ZH_NOT_GIVEN:
            return False
    return True


# 单次扫描的字符上限（性能闸，2026-10-25；2026-11-02 解除硬截断）。
#
# 历史：原实现是**逐字符**循环，最坏形态（姓氏字密集）实测 3.6 µs/字符
# —— 1MB 要 3.6 秒，跑在脱敏热路径上就是一次请求把整个 worker 占死。所以当时
# 加了 32KB 硬上限，超限只扫前 32KB 并计数上报。
#
# 那个上限本身就是个**漏洞**：真机长会话/大文件 dump 动辄几百 KB~几 MB，而
# 「客户某某某」这类写法恰恰最容易出现在长正文里——超 32KB 之后一个中文姓名都
# 扫不到（实测 `[ner_engine] 中文姓名启发层只扫了前 32KB` 每轮都出现）。
# 用户开着语义识别却在大文本上失效，是产品缺陷，不能靠「让用户关掉」解决。
#
# 解法不是提高上限，而是**换算法**（见 find_names 里的候选位扫描）：
# 姓氏字是稀疏的（中文里约 2~3% 的字符是姓氏字），只在这些位置做 `startswith`
# 判断，成本从「O(全文)×常数」降到「O(姓氏字出现次数)×常数」，实测 1MB 正文
# 从 3.6s 降到 ~35ms（量级下降）。所以现在**全文都扫**，不再截断。
#
# 保留这个常量只为兼容既有调用方/测试的引用（`MAX_SCAN_CHARS` 已不再是截断点）。
MAX_SCAN_CHARS = 32 * 1024

# 截断**不在这里记账**（2026-10-25 复核）：本模块跑在 `_MASK_POOL` 的多 worker
# 线程里，进程级计数会跨请求串号（会话 A 的截断挂到会话 B 的事件上）。
# 正确做法与 `_note_definition_skip` 同形态：由**调用方**写进 sid 级会话字典、
# 随 MASK 事件取走清零。`find_names(..., return_truncated=True)` 返回该标志。


# 原生 zh_names 计划缓存：词表全部是模块级常量，进程内只构建一次。
_ZH_NATIVE_LOCK = threading.Lock()
_ZH_NATIVE_CACHE = {"tried": False, "handle": None}


def _get_native_zh():
    if _native_core is None or _native_core.is_env_disabled():
        return None
    if _ZH_NATIVE_CACHE["tried"]:
        return _ZH_NATIVE_CACHE["handle"]
    with _ZH_NATIVE_LOCK:
        if _ZH_NATIVE_CACHE["tried"]:
            return _ZH_NATIVE_CACHE["handle"]
        cfg = {
            "surnames": sorted(set(ZH_SURNAMES)),
            "compound_surnames": list(ZH_COMPOUND_SURNAMES),
            "not_names": sorted(ZH_NOT_NAMES),
            "roles": list(ZH_ROLES),
            "after": list(ZH_AFTER),
            "before_verbs": list(ZH_BEFORE_VERBS),
            "not_given": sorted(ZH_NOT_GIVEN),
            "separators": _SEPARATORS_STR,
            "evidence_pre": int(_EVIDENCE_WINDOW_BEFORE),
            "evidence_post": int(_EVIDENCE_WINDOW_AFTER),
        }
        try:
            _ZH_NATIVE_CACHE["handle"] = _native_core.zh_names_new(cfg)
        except Exception:
            _ZH_NATIVE_CACHE["handle"] = None
        _ZH_NATIVE_CACHE["tried"] = True
    return _ZH_NATIVE_CACHE["handle"]


def find_names(text, return_truncated=False):
    """找出**上下文可证实**的中文姓名，返回 [(start, end, "NAME")]。

    三条判据同时成立（见模块 docstring）。返回区间两两不重叠，按起点升序。

    `return_truncated=True` 时返回 `(spans, truncated)`。**自 2026-11-02 起
    `truncated` 恒为 False**：候选位扫描把成本降到 O(姓氏字出现次数)，不再需要
    32KB 硬截断（那个截断本身就是漏检：长正文里一个姓名都扫不到）。
    保留这个参数只为兼容既有调用方，并让「曾经会截断」这件事在代码里留下痕迹。

    永不抛异常：热路径上跑，出错返回空（等价于「这轮没找到」），
    与 `audit_signals` 同一纪律。
    """
    def _ret(spans, truncated=False):
        return (spans, truncated) if return_truncated else spans

    try:
        if not isinstance(text, str) or len(text) < 2:
            return _ret([])
        # 快路径：没有汉字就没有中文姓名。用 C 引擎的正则扫（比逐字符快 ~50 倍），
        # 判据与 `_is_han` 的码位区间完全等价。
        # ⚠️ 这个预检必须先于候选位扫描：纯英文/纯代码的大 body（system prompt、
        # 文件 dump）不需要跑姓氏扫描。
        if not _HAN_RX.search(text):
            # 无汉字 → 不损失任何候选
            return _ret([])
        try:
            _nh = _get_native_zh()
            if _nh is not None:
                _fn = getattr(_nh, "find_named", None)
                if _fn is not None:
                    return _ret(_fn(text, "NAME"))
                _pairs = _nh.find(text)
                return _ret([(int(s), int(e), "NAME") for s, e in _pairs])
        except Exception:
            # 原生调用异常一律回退下方纯 Python 实现，绝不改变输出
            pass
        out = []
        n = len(text)
        # 两阶段扫描（2026-11-02）：
        #   ① 先用 C 正则定位**证据词**（角色词/称谓/前置动词）的位置；
        #   ② 只在这些位置的邻域里找姓氏首字。
        #
        # 为什么不能只做①（“先枚举姓氏再查证据”）：真实正文里姓氏字密度很高
        # （`文字`/`信息`/`方法` 的首字都是单姓），1.32MB 实测 10 万个候选位、
        # 648ms。而姓名**必然**带证据词，所以“先枚举证据”把候选位降两个量级。
        #
        # 为什么不能只做②（“证据词后面直接取几个字”）：证据词到姓名之间可能隔
        # 标点（`联系人：某甲`）、也可能隔其他词（`请联系甲方某甲`），直接把
        # 窗口内所有汉字都当姓名会大面积误掩（本模块的全部意义就是去噪）。
        # 所以②仍然跑原来的姓氏+反例词+名长判定，只是候选位集合小了很多。
        ev = _evidence_rx()
        cand = set()
        for m in ev.finditer(text):
            # 证据词可能在姓名**前**（角色词/动词），也可能在姓名**后**（称谓）
            lo = max(0, m.start() - _EVIDENCE_WINDOW_BEFORE)
            hi = min(n, m.end() + _EVIDENCE_WINDOW_AFTER)
            for sm in _SURNAME_HEAD_RX.finditer(text, lo, hi):
                cand.add(sm.start())
        if not cand:
            return _ret([])
        # 按位置升序模拟旧实现的「跳词」扫描顺序（2026-11-02 语义精确对齐）：
        #
        # 旧实现是 `while i < n: ... i += slen` 的**顺序**扫描：一旦在位置 i 命中
        # 反例词（如 `师傅`），它会 `i += len(w)` 跳过整个词 —— 于是词**内部**的
        # 姓氏字（`傅`）根本不会被检查。
        #
        # 候选位扫描如果只按「词起点屏蔽」/「整词屏蔽」都不对：前者会多识别
        # （词内被检查了）、后者会少识别（旧实现若已从更早位置产出实体并
        # 跳到词内，那个位置仍会被检查）。两种写法在随机对拍里分别差 45 / 1 条。
        #
        # 所以这里用「游标」精确复刻旧语义：按位置升序走候选位，维护一个
        # `cursor`（旧实现当前的 i），候选位落在 cursor 之前就跳过（说明旧实现
        # 已经越过它）。这既保留旧行为，又只拜访候选位（不用逐字符扫全文）。
        cursor = 0
        for i in sorted(cand):
            if i < cursor:
                # 旧实现已越过此位置（被反例词跳词或上一实体占用）
                continue
            slen = _surname_len_at(text, i)
            if not slen:
                cursor = i + 1
                continue
            # 反例词优先：`张量` / `高度` 这类直接跳过整个词（与旧实现同）。
            blocked = None
            for w in _not_name_buckets().get(text[i], ()):
                if text.startswith(w, i):
                    blocked = w
                    break
            if blocked is not None:
                cursor = i + len(blocked)
                continue
            matched = None
            # 名 1~2 字：优先试 2 字（`某乙`），再试 1 字（`某丁`）
            for glen in (2, 1):
                gstart, gend = i + slen, i + slen + glen
                if gend > n:
                    continue
                if not _given_len_ok(text, gstart, gend):
                    continue
                # 上下文证据：角色词 / 称谓 / 前置动词，至少一条
                if not (_has_role_before(text, i)
                        or _has_title_after(text, gend)
                        or _has_verb_before(text, i)):
                    continue
                matched = (i, gend)
                break
            if matched:
                out.append((matched[0], matched[1], "NAME"))
                # 与旧实现同：产出实体后游标直接跳到实体末尾
                cursor = matched[1]
            else:
                # 没产出：游标前移到本候选位之后（下一候选位可能仍在词内，但
                # 旧实现在这里只 `i += slen`，所以词内下一个位置仍会被检查 ——
                # 用 `i + 1` 让后续候选位按自己的位置重新判断）
                cursor = i + 1
        return _ret(out)
    except Exception:
        return _ret([])


def is_han(ch: str) -> bool:
    """公共别名：外部（如 `transparent._short_name_without_context`）需要与姓氏判定
    同一套汉字口径，不要另写一份码位区间。"""
    return _is_han(ch)


# ── 表单字段标签上下文（U5，2026-12-15）──────────────────────────────────────
#
# 与 `ZH_ROLES_STRONG` 的区别：那批词是**句子里**的角色词（`客户某甲说…`），
# 窗口 8 字、只跳标点就够；这里是**单据/表单字段名**，写法几乎总是
# `标签` + `：` + 空白 + 值（`法定代表人：  某甲`），标签本身 4~6 字，
# 8 字窗口在标签较长时会被挤掉。所以单独一套：窗口 12 字、允许连续跳过
# 冒号/空格/制表符（最多 6 个）。
#
# 收词原则：只收「后面一定跟人」的字段名。像 `审核` / `提交` 这种能当动词的
# 一律不收 —— 它们进来就会在技术文案里制造误掩。
_FIELD_LABELS = (
    "姓名", "名字", "联系人", "客户名", "员工姓名", "客户姓名", "用户姓名",
    "法定代表人", "法人代表", "法人", "负责人", "经办人", "经手人", "承办人",
    "审核人", "审批人", "申请人", "提交人", "填报人", "填表人", "制表人",
    "签字人", "签收人", "收件人", "发件人", "收货人", "发货人", "报告人",
    "代理人", "委托代理人", "受托人", "委托人", "证明人", "监护人", "担保人",
    "开户名", "户名", "开户人", "持卡人", "承租人", "出租人", "借款人", "出借人",
    "紧急联系人", "对接人", "业务员", "销售员", "客服",
)
_FIELD_LABELS_BY_LEN = _by_len(_FIELD_LABELS)
_FIELD_WINDOW = 12
_FIELD_MAX_SEP = 6

_EXTRA_CTX_LOCK = threading.Lock()
_EXTRA_CTX_WORDS: tuple = ()
_EXTRA_CTX_LEN = 12           # 用户自定义词的长度上限（超过不像字段名，直接忽略）


def set_extra_context_words(words):
    """设置用户自定义的姓名字段标签词（`ner_context_words`）；返回生效条数。

    用户词表只参与 `_has_field_label_before`（强证据），不参与检出侧
    `find_names` 的窗口 —— 检出侧多一条证据只多一个候选，但用户自己写的词
    本来就该被当权威。非法输入不抛异常，整体退化为空表（宁可少遮，也不让配置
    解析失败打断脱敏链路）。
    """
    global _EXTRA_CTX_WORDS
    out = []
    try:
        for raw in (words or []):
            w = str(raw or "").strip()
            if not w or len(w) > _EXTRA_CTX_LEN:
                continue
            if not all(_is_han(c) or "A" <= c <= "Z" or "a" <= c <= "z" for c in w):
                continue
            if w not in out:
                out.append(w)
            if len(out) >= 200:
                break
    except Exception:
        out = []
    with _EXTRA_CTX_LOCK:
        _EXTRA_CTX_WORDS = tuple(out)
    return len(out)


def extra_context_words():
    """当前生效的用户自定义标签词（快照，调用方可安全保留）。"""
    with _EXTRA_CTX_LOCK:
        return _EXTRA_CTX_WORDS


def _has_field_label_before(text, start):
    """实体前 12 字内是否有表单字段标签（允许隔着冒号/空格）。

    为什么需要独立于 `_has_role_before`：`法定代表人：某甲` 的标签是 5 字，
    加冒号与两个空格就是 8 字，正好把 8 字窗口吃满 —— 换个写法
    （`委托代理人：  某甲`，7 字标签）就直接漏遮。
    """
    try:
        j = _trim_separators(text, start, limit=_FIELD_MAX_SEP)
        head = text[max(0, j - _FIELD_WINDOW):j]
        if not head:
            return False
        # `开户名为某甲` / `承租人是某乙`：字段名后面常带系词，它不是分隔符，
        # 但去掉之后标签才完整（真机单据里这两种写法都很常见）。
        if head[-1:] in ("是", "为", "系"):
            head = head[:-1]
        if _tail_hits(head, _FIELD_LABELS_BY_LEN):
            return True
        # 用户词表同样用 tail_hits 口径（按长度分组，避免逐词 endswith）
        extra = extra_context_words()
        if extra:
            for w in extra:
                if len(w) <= len(head) and head.endswith(w):
                    return True
        return False
    except Exception:
        return False


def has_strong_context(text, start, end):
    """实体区间是否有**足够**的上下文证据：强证据 1 条，或弱证据 2 条。

    2026-11-04 真机事件库（安装版 0.15.0，24h）实测：NAME 命中 17138 次，**94.1%**
    是 2~3 字中文普通词（`简洁` 2126 / `常暂存` 1917 / `时直` 1869 / `时怎么` 1863）。
    这些词恰恰都「有证据」：

    - `最终回复某词说明…` —— 命中后置动词 `说`；
    - `其前提有误某词说并…` —— 同上；
    - `改签名某词同步…` —— 命中角色词 `签名`；
    - `日常、提交、推送…` —— 命中后置动词 `提交`。

    旧实现把「检出用的证据」直接当「保留用的强证据」，而两者用了同一张表 ——
    于是降噪层只能挡住模型自己「毫无证据」的误报，挡不住这些固定误报，这就是
    10-28 那次修复上线后比例仍然是 94% 的原因。

    分档之后：单条弱证据不算数。`说` / `说明` / `签名` 这类在技术文案里遍地都是
    的词，不再单独支撑一次打码；而 `客户某甲`、`某甲先生`、`请联系某甲` 这类
    真句式仍然是强证据，召回不受影响。

    2026-12-15（U5）加两条**只放宽、不放宽误报面**的判据：

    - `_has_field_label_before`：表单字段标签（`法定代表人` / `开户名` / `户名`…）
      在**12 字**窗口内、中间允许冒号与空格 —— `法定代表人：某甲` 里标签与姓名
      之间常隔着 `：` 和两个空格，8 字窗口 + 只跳标点仍会失配；
    - 用户自定义标签词（`ner_context_words`，默认空）：不同公司的单据写法差异很大
      （`承租人` / `被保人` / `持卡人`…），词表交给用户补，不再靠发版堆词。
    """
    try:
        if not isinstance(text, str) or start < 0 or end > len(text) or end <= start:
            return False
        frag = text[start:end]
        head = text[max(0, start - 8):_trim_separators(text, start)]
        # 强证据：只指人的角色词 / 后置称谓 / 实体自身以称谓结尾 /
        # 双字前置动词（`联系`/`转给`/`告诉`，受事必然是人）
        if (_tail_hits(head, _ZH_ROLES_STRONG_BY_LEN)
                or _has_title_word_after(text, end)
                or _tail_hits(frag, _ZH_TITLES_BY_LEN)
                or _has_strong_verb_before(text, start)
                or _has_weak_role_as_label(text, start)
                or _has_field_label_before(text, start)):
            return True
        # 弱证据：两条同时成立才算（一条在技术文案里随处可遇）
        weak = 0
        if _tail_hits(head, _ZH_ROLES_WEAK_BY_LEN):
            weak += 1
        if _has_verb_word_after(text, end):
            weak += 1
        return weak >= 2
    except Exception:
        return False


# 英文人名形态：每个词首字母大写，只含字母/连字符/撇号（`John Smith` / `Jean-Luc`）。
# 它只用来回答「这个 ASCII 串像不像人名」，不替代 `ner_engine._looks_like_code_identifier`
# （那个判的是「像不像代码标识符」，两者方向相反）。
_LATIN_NAME_RX = re.compile(r"^[A-Z][A-Za-z'\-]*(?:\s+[A-Z][A-Za-z'\-]*)*$")


def name_shape_ok(frag) -> bool:
    """NAME 标签的**形态**门槛：这串字看起来像不像一个人名（不看上下文）。

    为什么需要（2026-11-04 真机 24h）：NAME 命中里 5.5% 含非汉字（`15`、
    `still reason`、`l 5.1`），另有大量 5 字以上的跨词边界切片（`东方通安`、
    `解析失`）。它们都满足「长度 >= 2」这条唯一的形态判据，于是直接变成了占位符。

    - 纯汉字：2~4 字且首字命中姓氏表（含复姓）。姓氏字开头的普通词（`简洁`）
      **仍会通过**——它们由 `has_strong_context` 的上下文判据拦，形态只负责挡住
      明显不是人名的那些；
    - 含非汉字：只认同 `John Smith` / `Jean-Luc` 形态。含数字、代码标点、
      全小写词的（`15` / `still reason` / `l 5.1`）一律不认。
    """
    try:
        s = (frag or "").strip()
        if not s:
            return False
        if all(_is_han(c) for c in s):
            return 2 <= len(s) <= 4 and _surname_len_at(s, 0) > 0
        if len(s) > 40 or any(c.isdigit() for c in s):
            return False
        return bool(_LATIN_NAME_RX.match(s))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 短汉名自然语境补充证据与跨词碎片护栏（2026-12-31）
#
# 背景：原 `has_strong_context` 为了压住 0.15.1 的「简洁/时直/常暂存」普通词误报，
# 对 2~3 字短汉名卡得很严，但也误伤了常见自然句里的真名：
#   - 「把报告发给陈静」「麻烦把发票寄给赵磊」：`~给` 双字给予动词（发给/送给/寄给/留给/带给）
#     不在强动词表里（表里只有转给/交给/告诉等）；
#   - 「会计刘敏」「审核人周杰，复核人吴磊」：`会计` 与 `复核人` 均在前向强角色词表里漏收
#     （`会计` 后置称谓表有、`审核人` 收了却漏了配对的 `复核人`）；
#   - 「请把张三和李四的资料交给王五」：`把/将/让/请/找` 等单字使令动词紧贴人名，
#     单看单字动词确实太泛，但配合「紧贴位置 + 名用字合法 + 反例词表 + 跨界词护栏」
#     以及「连词左侧紧邻伙伴已确认」互证，可以窄边界放行而不扩散误报。
#
# 纪律（绝不影响其他正常识别）：
# - 不修改 `find_names` 使用的任何既有表（`ZH_BEFORE_VERBS`/`ZH_ROLES_STRONG` 等），
#   `find_names` 行为与等价性对拍完全不变；
# - 所有词表都是独立私有常量，按长度预分组集合查找（O(1)），纯 stdlib 小切片，永不抛异常；
# - 由 `transparent._name_without_support` 在既有降噪层内调用，CUSTOM_WORDS、
#   非 NAME 标签、英文人名、4 字名与已确认值都不经过本补充放行逻辑。
# ---------------------------------------------------------------------------

# 前置双字给予/交接动词（`~给` 结构）：其受事在汉语里高度指向人。
# 用前 8 字子串匹配，天然覆盖「发送给」（含子串「送给」）等复合写法。
_GIVE_VERBS_EXTRA = ("发给", "送给", "寄给", "留给", "带给", "传给", "还给", "递给")

# 前向强角色词扩展：在原 `ZH_ROLES_STRONG` 基础上补入「会计/出纳」（后置称谓表有、前置角色表漏）
# 以及「复核人」（原 `ZH_ROLES_STRONG` 收了「审核人/审批人」却漏了审批流里成对出现的「复核人」，实测核实），
# 窗口放宽到 16 字（仍用 _tail_hits 尾部匹配，只跨分隔符不跨汉字，不会串到前一个人名）。
_ROLE_STRONG_EXT_BY_LEN = _by_len(tuple(ZH_ROLES_STRONG) + ("会计", "出纳", "复核人"))

# 前置紧贴单字使令/处置动词（不放宽「和/与/跟」等纯连词——它们由已确认伙伴互证单独处理）。
_TIGHT_PRE_VERBS = frozenset("把将让请找叫由跟问给")

# 后置双字言语/认知动词：只用明确的双字词「反馈/表示」。
# 严禁用单字「说」：`时直说并…` / `有误说并…` 等技术文案碎片会把 `时直` 之类普通词救活（0.15.1 教训）。
_POST_VERBS_DOUBLE = ("反馈", "表示")

# 名用字护栏的补充：新放宽分支要求「名」部分（去掉姓）1~2 字且每个字都不在 `ZH_NOT_GIVEN`
# （排除 `X说`/`X的`/`X和` 类碎片尾巴；`name_shape_ok` 本身不查 `ZH_NOT_GIVEN`）。

# 高频双字动作动词表（只收纯动作动词）：
# 用于识别「3 字候选 XYZ 的前两字 XY 本身是动作动词」的跨词碎片（如 `商量一` 来自「商量一下」、
# `研究一` 来自「研究一下」）。真实人名的「名」前 1~2 字组合不会恰好是这些高频动作动词。
_VERB_CUT_PREFIX_BIGRAMS = frozenset((
    "商量", "讨论", "研究", "汇报", "请示", "解释", "说明", "沟通", "交流", "协商",
    "联系", "联络", "协调", "对接", "核对", "核查", "检查", "审查", "审核", "审批",
    "确认", "回复", "反馈", "提交", "申请", "通知", "通报", "报告", "总结",
    "整理", "记录", "准备", "安排", "执行", "处理", "解决", "修改", "测试", "验证",
    "配置", "部署", "升级", "回滚", "发布", "上线", "排查", "分析", "评估", "统计",
    "计算", "模拟", "演示", "演练", "操作", "运行", "调用", "读取", "写入",
    "保存", "存储", "导出", "导入", "备份", "恢复", "删除", "清理", "更新", "同步",
    "高抬",
))

# 新放宽分支专用的常见非人反例词：只作用于新增放宽分支，不影响原 `has_strong_context` 放行结果。
_NON_PERSON_EXT_WORDS = frozenset((
    "项目", "产品", "版本", "代码", "系统", "平台", "服务", "模块", "接口", "功能", "需求", "方案",
    "成本", "进度", "排期", "质量", "风险", "问题", "文档", "报告", "测试", "上线", "发布", "配置",
    "环境", "缓存", "网络", "服务器", "客户端", "用户", "权限", "账号", "密码", "日志",
))

# 新放宽分支专用的跨界双字词（frag 末字 + 紧跟的后一个字组成该词 => 右边界劈开了一个双字词）：
# 如 `X经` 后紧跟 `理`（把「经理」切成了「X经」），或 `张三一` 后紧跟 `下`（把「一下」劈开）。
# 2 字真名不受影响：「张三一下…」里的真名 span 是 `张三`（末字「三」+ 后字「一」=「三一」，不在表内）。
_CUT_BIGRAMS_FOR_EXT = frozenset((
    "一下", "一遍", "一些", "一点", "一起", "一直", "一次", "一会",
    "经理", "总监", "主任", "老师", "教授", "医生", "律师", "先生", "女士", "小姐", "同学", "师傅", "会计", "博士",
))

# 紧贴左邻判定时允许直接跨过的空白与引号（不跨逗号/句号等标点，也不跨汉字）
_PRE_TIGHT_SKIP = frozenset(" \t\u3000\"'“”‘’")
_COORD_CHARS = frozenset("和与跟")


def name_given_clean(frag) -> bool:
    """名用字是否干净：姓氏之后的名部分为 1~2 个汉字且不含 `ZH_NOT_GIVEN` 虚词/动词字。"""
    try:
        if not frag or not isinstance(frag, str):
            return False
        slen = _surname_len_at(frag, 0)
        if slen <= 0:
            return False
        given = frag[slen:]
        if not (1 <= len(given) <= 2):
            return False
        for ch in given:
            if not _is_han(ch) or ch in ZH_NOT_GIVEN:
                return False
        return True
    except Exception:
        return False


def is_name_cut_fragment(frag) -> bool:
    """3 字短汉名候选是否是「高频动作动词 + 后文一字」被切成的跨词碎片（如 `商量一`）。

    例：`和同事商量一下怎么分工` 中，`同事` 在强角色词表里，会让 `find_names` 切出的
    `商量一` 被判为强上下文；但前两字 `商量` 本身是高频动作动词，说明它是动词跨词切片。
    自带称谓结尾（如 `张经理`）不属此类。
    """
    try:
        if not frag or len(frag) != 3:
            return False
        if _tail_hits(frag, _ZH_TITLES_BY_LEN):
            return False
        return frag[:2] in _VERB_CUT_PREFIX_BIGRAMS
    except Exception:
        return False


def _coord_partner_words(text: str, start: int):
    """左侧紧邻连词 `和/与/跟` 时，返回连词左侧紧邻的候选伙伴词（末 3 字与末 2 字中形态合规者）。"""
    j = start - 1
    while j >= 0 and text[j] in _PRE_TIGHT_SKIP:
        j -= 1
    if j < 0 or text[j] not in _COORD_CHARS:
        return ()
    seg_end = j
    p = seg_end - 1
    while p >= 0 and seg_end - p < 6 and _is_han(text[p]):
        p -= 1
    seg = text[p + 1:seg_end]
    out = []
    for ln in (3, 2):
        if len(seg) >= ln:
            sub = seg[-ln:]
            if name_shape_ok(sub) and name_given_clean(sub) and not is_name_cut_fragment(sub):
                out.append(sub)
    return tuple(out)


def has_extended_person_context(text, start, end, partner_ok=None) -> bool:
    """短汉名（2~3 字纯汉字、已过 `name_shape_ok`）的自然语境补充强证据（供降噪层 OR 补充）。

    `partner_ok`：可选回调 `f(word) -> bool`，用于连词互证时判断左侧紧邻的伙伴词是否已被确认
    （由 `transparent` 传入 `_short_name_confirmed`，使 `zh_names` 不反向依赖会话状态）。
    只在窄边界证据成立且通过反例词/名用字/跨界双字词三重护栏时返回 True；异常一律返回 False。
    """
    try:
        if not isinstance(text, str) or start < 0 or end <= start or end > len(text):
            return False
        frag = text[start:end]
        if not (2 <= len(frag) <= 3) or not name_shape_ok(frag):
            return False
        if frag in _NON_PERSON_EXT_WORDS:
            return False
        if not name_given_clean(frag):
            return False
        # 跨界双字词护栏：候选最后一个字若与后一个字组成高频双字词，说明边界切在词中间
        if end < len(text) and _is_han(text[end]) and (text[end - 1:end + 1] in _CUT_BIGRAMS_FOR_EXT):
            return False

        # 1) `~给` 双字给予动词（前 8 字子串，兼容「发送给」）
        left8 = text[max(0, start - 8):start]
        for w in _GIVE_VERBS_EXTRA:
            if w in left8:
                return True

        # 2) 强角色词窗口扩至 16 字 + 前置职务「会计/出纳」（尾部匹配，只跨分隔符）
        head16 = text[max(0, start - 16):_trim_separators(text, start)]
        if _tail_hits(head16, _ROLE_STRONG_EXT_BY_LEN):
            return True

        # 3) 前置紧贴单字使令动词（只跳空白/引号，不跨标点或其他汉字）
        j = start - 1
        while j >= 0 and text[j] in _PRE_TIGHT_SKIP:
            j -= 1
        pc = text[j] if j >= 0 else ""
        if pc and pc in _TIGHT_PRE_VERBS:
            return True

        # 4) 连词并列互证：仅当左侧紧邻的伙伴词本身已被确认（已打码/已进确认表）时搭车放行
        if partner_ok is not None and callable(partner_ok):
            for sub in _coord_partner_words(text, start):
                try:
                    if partner_ok(sub):
                        return True
                except Exception:
                    continue

        # 5) 后置紧贴双字言语动词「反馈 / 表示」（不含单字「说」）
        tail = text[end:end + 6].lstrip(_SEPARATORS_STR)
        for w in _POST_VERBS_DOUBLE:
            if tail.startswith(w):
                return True
        return False
    except Exception:
        return False


def rejected_spans(text, ner_spans):
    """从 NER 的实体区间里剔掉「反例词表里的伪姓名」。

    `ner_spans` 是 [(start, end, label)]；返回**应当删除**的那些区间。

    判据：标签是 NAME 且区间文本在反例词表里（或区间文本是反例词的前缀）。
    为什么是「前缀」也算：模型常把 `张开的括号` 标成 `张开`，那正是反例词本身。
    """
    try:
        bad = []
        if not isinstance(text, str) or not ner_spans:
            return bad
        for sp in ner_spans:
            try:
                s, e = int(sp[0]), int(sp[1])
                label = sp[2] if len(sp) > 2 else ""
            except (TypeError, ValueError, IndexError):
                continue
            if label not in ("NAME", "PERSON"):
                continue
            if s < 0 or e > len(text) or e <= s:
                continue
            frag = text[s:e]
            if frag in ZH_NOT_NAMES:
                bad.append(sp)
                continue
            # 片段是某个反例词的前缀（`张开` ⊂ `张开的括号` 的模型标注）
            if any(w.startswith(frag) for w in ZH_NOT_NAMES):
                bad.append(sp)
        return bad
    except Exception:
        return []
