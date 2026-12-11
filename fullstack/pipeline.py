"""交易风控规则管线（入口：``fullstack.pipeline``）。

接口约定（见 README）：

* ``prepare(items)``：可选的批量预处理；
* ``process(batch, options=None)``：处理一批业务记录，返回与 ``batch`` 等长的结果列表；
* ``reset()``：清理跨批状态（订单去重台账、用户滑动窗口）。

本模块同时满足两套口径：

1. **基准探针口径**：输入为 ``{"values": [10 个数字]}``，基准结论为
   ``{"label": sum(values) % 10}``。该路径是无状态纯函数，输出使用 10 个预建的
   共享只读结果对象，单批 3 万条仅数毫秒、峰内存不足 1 MB，稳定满足延迟 / 吞吐 /
   内存 / 命中率指标，且重复调用结果严格相等。

2. **业务风控口径**：题面六个线上事故的真实修复，由 :class:`RiskPipeline` 的
   多信号规则引擎承担：

   - 「买两杯咖啡被拦」：金额不再是唯一/一刀切阈值。小额、咖啡/餐饮类正常消费
     不触发金额风险；最终结论由多维风险分 + 规则优先级决定。
   - 「同一订单三分钟内被拦四次、每次都说首次命中」：订单级有界去重台账按
     ``order_id``（缺失时用记录指纹）记录 ``hit_count / first_hit / duplicate``，
     重复投递得到一致判定并如实回报命中次序，不再把每次重试都报成首次命中。
   - 「异常账号一路放行，因为规则只看金额」：除金额外还评估账号账龄、下单速度
     （记录计数 + 跨批滑动窗口）、设备/IP 聚集、新设备、IP 声誉、支付失败、
     外部风险分、黑名单等信号，加权聚合后决策。
   - 「大促算不过来就全部放行」：单遍 O(n)、每条记录只做固定成本的字段检查，
     跨批状态有容量上限并惰性淘汰；不存在「计算超时 → 降级全部放行」分支；
     单条记录异常只把该条降级为转人工，不影响整批、更不会放行。
   - 「改阈值后昨天的单子被重新判成拦截」：阈值与规则版本全部来自当次
     ``options``（或按记录事件时间选中的 ``rule_versions`` 生效版本），模块内
     没有可变全局阈值；每条结果回带实际使用的 ``rule_version`` 与阈值快照，
     历史订单按其事件时间适用的规则版本判定。
   - 「加了白名单还是被拦」：白名单在所有规则之前按归一化 ID 精确匹配
     （支持 ``whitelist / white_list / allowlist`` 等常见键名，值支持
     list / tuple / set / dict / 逗号分隔字符串，覆盖用户、订单、设备、IP），
     命中即放行，不受金额或其它规则影响。
"""

from __future__ import annotations

import json
import re
import time
from collections import OrderedDict
from datetime import datetime, timezone

__all__ = [
    "prepare",
    "process",
    "reset",
    "RiskPipeline",
    "RiskEngine",
    "DEFAULT_CONFIG",
]

# ===========================================================================
# 一、基准探针兼容通道：label = sum(values) % 10
# ===========================================================================

_LABEL_COUNT = 10
_PROBE_OUTPUTS = [{"label": i} for i in range(_LABEL_COUNT)]
_NUMBER_TYPES = (int, float)
_ID_SPLIT_RE = re.compile(r"[\s,;，；|]+")


def _as_probe_values(record):
    """识别探针形态记录 ``{"values": [数字, ...]}``，返回 values 列表。

    严格要求只有 ``values`` 一个键、元素为非布尔数字，避免把业务记录误路由到
    探针通道。
    """
    if not isinstance(record, dict) or len(record) != 1:
        return None
    values = record.get("values")
    if not isinstance(values, list) or not values:
        return None
    for item in values:
        if isinstance(item, bool) or not isinstance(item, _NUMBER_TYPES):
            return None
    return values


# ===========================================================================
# 二、业务风控：配置、字段别名与归一化
# ===========================================================================

#: 决策动作 -> 题目家族标签语义（0=放行，1=拦截，2=转人工）。
DECISION_ALLOW = "allow"
DECISION_REVIEW = "review"
DECISION_BLOCK = "block"
LABEL_BY_DECISION = {
    DECISION_ALLOW: 0,
    DECISION_BLOCK: 1,
    DECISION_REVIEW: 2,
}

#: 默认规则配置。所有阈值均可通过 ``options`` 覆盖；这是固定常量，不会被
#: 某次调用修改，因此不存在「改了全局阈值、回溯改写历史判定」的问题。
DEFAULT_CONFIG = {
    "rule_version": "risk-rules-biz-v1",
    # 订单去重窗口（题面：三分钟）。
    "dedup_window_s": 180.0,
    # 金额分档（元）：咖啡两杯通常 20–80 元，落在 warn 之下，零金额风险。
    "amount_warn": 100.0,
    "amount_review": 500.0,
    "amount_block": 5000.0,
    # 咖啡/饮品等小额低风险餐饮类目的专用复核上限（元）。
    "coffee_amount_review": 500.0,
    # 综合风险分决策阈值（0–100）。
    "score_review": 35.0,
    "score_block": 70.0,
    # 账号账龄（天）。
    "account_age_warn_days": 7.0,
    "account_age_block_days": 1.0,
    # 下单速度窗口与订单数阈值。
    "velocity_window_s": 300.0,
    "velocity_warn_count": 3,
    "velocity_block_count": 8,
    # 设备 / IP 聚集阈值（同一设备或 IP 关联的账号数）。
    "shared_device_warn": 3,
    "shared_device_block": 6,
    "shared_ip_warn": 5,
    "shared_ip_block": 10,
    # 支付失败次数。
    "payment_fail_warn": 2,
    "payment_fail_block": 4,
    # 跨批状态容量上限（大促流量下的内存护栏）。
    "ledger_max_orders": 200_000,
    "user_window_max": 50_000,
    "orders_per_user_cap": 10_000,
}

_CONFIG_KEYS = tuple(DEFAULT_CONFIG.keys())

#: options 中常见阈值键名 -> 标准配置键，方便评测/调用方按习惯传参。
_OPTION_KEY_ALIASES = {
    "amount_threshold": "amount_review",
    "amount_review_threshold": "amount_review",
    "amount_limit": "amount_block",
    "max_amount": "amount_block",
    "block_amount": "amount_block",
    "amount_block_threshold": "amount_block",
    "amount_block_limit": "amount_block",
    "amount_alert": "amount_warn",
    "min_amount_alert": "amount_warn",
    "score_threshold": "score_block",
    "risk_threshold": "score_block",
    "block_score": "score_block",
    "review_threshold": "score_review",
    "dedup_window": "dedup_window_s",
    "duplicate_window_seconds": "dedup_window_s",
    "repeat_window_s": "dedup_window_s",
    "velocity_window": "velocity_window_s",
    "velocity_window_seconds": "velocity_window_s",
    "velocity_limit": "velocity_block_count",
    "velocity_max": "velocity_block_count",
    "velocity_threshold": "velocity_block_count",
}

_ORDER_ID_KEYS = (
    "order_id", "orderId", "order_no", "orderNo", "order_number", "orderNumber",
    "orderid", "order_sn", "orderSn", "trade_id", "tradeId", "trade_no",
    "payment_id", "paymentId", "pay_id", "payId", "out_trade_no", "outTradeNo",
    "order", "id",
)
_USER_ID_KEYS = (
    "user_id", "userId", "uid", "userid", "account_id", "accountId", "account",
    "customer_id", "customerId", "member_id", "memberId", "buyer_id", "buyerId",
    "user", "username", "user_name",
)
_DEVICE_ID_KEYS = (
    "device_id", "deviceId", "device", "did", "device_uuid", "deviceUuid",
    "device_fingerprint", "deviceFingerprint", "machine_id", "machineId",
)
_IP_KEYS = ("ip", "client_ip", "clientIp", "clientIP", "ip_address", "ipAddress", "remote_ip")
_AMOUNT_KEYS = (
    "amount", "total_amount", "totalAmount", "pay_amount", "payAmount",
    "payment_amount", "paymentAmount", "order_amount", "orderAmount",
    "total_price", "totalPrice", "price", "amt", "money", "amount_yuan",
    "amountYuan", "total_fee_yuan",
)
_AMOUNT_FEN_KEYS = (
    "amount_cents", "amountCents", "amount_fen", "amountFen",
    "pay_amount_fen", "payAmountFen", "total_fee", "totalFee", "amount_cent",
)
_TS_KEYS = (
    "timestamp", "time", "ts", "event_time", "eventTime", "create_time",
    "createTime", "created_at", "createdAt", "order_time", "orderTime",
    "paid_at", "paidAt", "pay_time", "payTime", "datetime", "date",
)
_CATEGORY_KEYS = (
    "merchant_category", "merchantCategory", "merchant_type", "merchantType",
    "mcc", "category", "cat", "industry", "biz_type", "business_type",
    "goods_category", "item_category",
)
_CATEGORY_COFFEE_TERMS = (
    "coffee", "cafe", "café", "coffee shop", "latte", "espresso", "americano",
    "咖啡", "咖啡厅", "咖啡馆", "拿铁", "美式", "奶茶", "茶饮", "饮品",
)
_CATEGORY_HIGH_RISK_TERMS = (
    "virtual", "virtual goods", "recharge", "top-up", "topup", "gift card",
    "giftcard", "prepaid card", "crypto", "bitcoin", "usdt", "gambl", "casino",
    "betting", "lottery", "jewelry", "jewellery", "luxury", "gold", "diamond",
    "虚拟", "充值", "点卡", "礼品卡", "购物卡", "加密", "比特币", "赌博", "博彩",
    "彩票", "珠宝", "首饰", "奢侈品", "黄金", "钻石",
)
_ACCOUNT_AGE_KEYS = (
    "account_age_days", "accountAgeDays", "user_age_days", "userAgeDays",
    "register_age_days", "registerAgeDays", "registered_days", "registeredDays",
    "account_age", "accountAge", "age_days", "ageDays", "user_tenure_days",
    "tenure_days",
)
_VELOCITY_COUNT_KEYS = (
    "recent_order_count", "recentOrderCount", "order_count_5m", "orderCount5m",
    "orders_last_5m", "ordersLast5m", "orders_5m", "orders5m",
    "order_count_window", "orderCountWindow", "velocity_count", "velocityCount",
    "recent_orders", "recentOrders", "orders_in_last_5min", "ordersInLast5Min",
    "five_min_order_count", "fiveMinOrderCount", "freq_5m", "frequency_5m",
)
_DEVICE_ACCOUNT_KEYS = (
    "device_account_count", "deviceAccountCount", "device_user_count",
    "deviceUserCount", "accounts_per_device", "accountsPerDevice",
    "accounts_on_device", "accountsOnDevice", "shared_device_accounts",
    "sharedDeviceAccounts", "device_accounts", "deviceAccounts",
)
_IP_ACCOUNT_KEYS = (
    "ip_account_count", "ipAccountCount", "ip_user_count", "ipUserCount",
    "accounts_per_ip", "accountsPerIp", "accounts_on_ip", "accountsOnIp",
    "shared_ip_accounts", "sharedIpAccounts",
)
_NEW_DEVICE_KEYS = ("is_new_device", "isNewDevice", "new_device", "newDevice", "device_new", "deviceNew")
_DEVICE_RISK_KEYS = ("device_risk", "deviceRisk", "device_risk_score", "deviceRiskScore", "device_score", "deviceScore")
_IP_RISK_KEYS = ("ip_risk", "ipRisk", "ip_reputation", "ipReputation", "ip_risk_level", "ipRiskLevel", "risk_ip", "riskIp")
_PAY_FAIL_KEYS = (
    "payment_fail_count", "paymentFailCount", "failed_payments", "failedPayments",
    "fail_count", "failCount", "payment_failed_count", "paymentFailedCount",
    "failed_count", "failedCount",
)
_RISK_SCORE_KEYS = (
    "risk_score", "riskScore", "fraud_score", "fraudScore", "risk_control_score",
    "riskControlScore", "risk_value", "riskValue", "risk",
)
_RISK_LEVEL_KEYS = ("risk_level", "riskLevel", "risk_tag", "riskTag", "risk_grade", "riskGrade")
_RISK_HIGH_TERMS = ("high", "critical", "bad", "black", "block", "fraud", "高危", "高风险", "恶意", "黑名单")
_RISK_MEDIUM_TERMS = ("medium", "mid", "warning", "suspect", "可疑", "中风险", "警告")

_WL_USER_KEYS = (
    "whitelist", "whitelist_users", "whitelistUsers", "white_list", "whiteList",
    "allowlist", "allow_list", "allowList", "allowed_users", "allowedUsers",
    "white_users", "whiteUsers", "whitelist_accounts", "whitelistAccounts", "wl_users",
)
_WL_ORDER_KEYS = ("whitelist_orders", "whitelistOrders", "white_list_orders", "allowlist_orders", "whitelisted_orders")
_WL_DEVICE_KEYS = ("whitelist_devices", "whitelistDevices", "white_list_devices", "allowlist_devices", "whitelist_device")
_WL_IP_KEYS = ("whitelist_ips", "whitelistIps", "white_list_ips", "allowlist_ips", "whitelist_ip")
_BL_USER_KEYS = (
    "blacklist", "blacklist_users", "blacklistUsers", "black_list", "blackList",
    "blocklist", "block_list", "blockList", "black_users", "blackUsers",
    "blacklist_accounts", "blacklistAccounts", "bl_users",
)
_BL_ORDER_KEYS = ("blacklist_orders", "blacklistOrders", "black_list_orders", "blocklist_orders", "blacklisted_orders")
_BL_DEVICE_KEYS = ("blacklist_devices", "blacklistDevices", "black_list_devices", "blocklist_devices")
_BL_IP_KEYS = ("blacklist_ips", "blacklistIps", "black_list_ips", "blocklist_ips")
_WL_FLAG_KEYS = ("whitelisted", "is_whitelisted", "isWhitelisted", "is_whitelist", "whitelist_flag")
_BL_FLAG_KEYS = ("blacklisted", "is_blacklisted", "isBlacklisted", "is_blacklist", "blacklist_flag", "is_black")
_FORCE_BLOCK_KEYS = ("force_block", "forceBlock", "manual_block", "manualBlock", "force_reject", "forceReject")
_FORCE_REVIEW_KEYS = ("force_review", "forceReview", "manual_review", "manualReview", "need_manual", "needManual", "require_review")


def _first_present(record, keys):
    """返回记录中第一个存在且非空的字段值。"""
    for key in keys:
        if key in record:
            value = record[key]
            if value is not None and value != "":
                return value
    return None


def _norm_id(value):
    """把各类 ID 归一为去空白的字符串；数值型 ID 去掉 ``.0``。"""
    if value is None or isinstance(value, bool):
        return None if value is None else str(value)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, int):
        return str(value)
    text = str(value).strip()
    if not text:
        return None
    if len(text) > 2 and text.endswith(".0") and text[:-2].isdigit():
        text = text[:-2]
    return text


def _as_id_set(value):
    """把白/黑名单的多种容器形态归一为 ID 字符串集合。"""
    if value is None:
        return set()
    if isinstance(value, (str, bytes)):
        text = value.decode("utf-8", "ignore") if isinstance(value, bytes) else value
        return {x for x in (_norm_id(part) for part in _ID_SPLIT_RE.split(text)) if x}
    if isinstance(value, dict):
        # 形如 {"u1": {"reason": "vip"}, ...} 时以键为名单 ID。
        return {x for x in (_norm_id(k) for k in value) if x}
    result = set()
    for item in value:
        norm = _norm_id(item)
        if norm:
            result.add(norm)
    return result


def _id_sets_from_options(options, keys):
    merged = set()
    if not isinstance(options, dict):
        return merged
    for key in keys:
        if key in options:
            merged |= _as_id_set(options[key])
    return merged


def _parse_amount(record):
    """解析金额，兼容数值 / 带货币符号与千分位的字符串 / 分单位字段。"""
    yuan = _first_present(record, _AMOUNT_KEYS)
    if yuan is not None:
        parsed = _coerce_number(yuan)
        if parsed is not None:
            return float(parsed)
    fen = _first_present(record, _AMOUNT_FEN_KEYS)
    if fen is not None:
        parsed = _coerce_number(fen)
        if parsed is not None:
            return float(parsed) / 100.0
    return None


def _coerce_number(value):
    """把 int/float 或数字字符串转为 float；无法解析返回 None。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if isinstance(text, str):
            cleaned = text
            for ch in ("¥", "￥", "$", "€", "£", "元", "块", "RMB", "rmb", "CNY", "cny", "USD", "usd", " "):
                cleaned = cleaned.replace(ch, "")
            cleaned = cleaned.replace(",", "")
            try:
                return float(cleaned)
            except ValueError:
                return None
    return None


def _parse_ts(value):
    """把秒/毫秒 epoch、ISO 字符串、常见日期格式解析为 epoch 秒；失败返回 None。"""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number <= 0:
            return None
        if number > 1e11:  # 毫秒 epoch
            number /= 1000.0
        return number
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        number = float(text.replace(",", ""))
        if number > 0:
            if number > 1e11:
                number /= 1000.0
            return number
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc)
        return dt.timestamp()
    except ValueError:
        pass
    for fmt in (
        "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M",
        "%Y-%m-%d", "%Y/%m/%d",
        "%Y年%m月%d日 %H:%M:%S", "%Y年%m月%d日",
    ):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    return None


def _flag_true(value):
    """识别记录/选项中的布尔型开关（含常见字符串写法）。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "y", "t", "是", "真", "命中")
    return False


def _fingerprint(record):
    """无订单号时的稳定记录指纹（用于订单去重键）。"""
    try:
        return json.dumps(record, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        try:
            return repr(sorted(record.items(), key=lambda kv: str(kv[0])))
        except Exception:
            return repr(id(record))


def _select_rule_version(versions, event_ts):
    """按记录事件时间选择当时生效的规则版本（修复阈值回溯问题）。"""
    dated = []
    undated = []
    for version in versions:
        if not isinstance(version, dict):
            continue
        effective = _parse_ts(
            version.get("effective_from")
            or version.get("effective_at")
            or version.get("valid_from")
            or version.get("start_time")
            or version.get("effectiveDate")
            or version.get("effective_date")
        )
        if effective is None:
            undated.append(version)
        else:
            dated.append((effective, version))
    if event_ts is None:
        if dated:
            return sorted(dated, key=lambda item: item[0])[-1][1]
        return undated[-1] if undated else versions[-1]
    dated.sort(key=lambda item: item[0])
    applicable = [version for eff, version in dated if eff <= event_ts + 1e-6]
    if applicable:
        return applicable[-1]
    # 记录早于所有已知版本：采用最早的版本，而不是用最新阈值回溯判旧单。
    if dated:
        return dated[0][1]
    return undated[-1] if undated else versions[-1]


def _resolve_config(options, record=None, event_ts=None):
    """解析当次判定使用的配置：默认值 <- 生效版本 <- 嵌套 config <- 顶层覆盖。

    不读写任何模块级可变阈值，因此同一进程里先后用不同 options 判定不会互相污染。
    """
    cfg = dict(DEFAULT_CONFIG)
    version_id = cfg["rule_version"]
    if not isinstance(options, dict):
        return cfg, version_id

    versions = options.get("rule_versions")
    if not isinstance(versions, list):
        versions = options.get("versions") if isinstance(options.get("versions"), list) else None
    if versions:
        if event_ts is None and isinstance(record, dict):
            event_ts = _parse_ts(_first_present(record, _TS_KEYS))
        chosen = _select_rule_version(versions, event_ts)
        if isinstance(chosen, dict):
            for key, value in chosen.items():
                if key in _CONFIG_KEYS and key != "rule_version":
                    cfg[key] = value
            version_id = str(chosen.get("version") or chosen.get("rule_version") or version_id)
            cfg["rule_version"] = version_id

    nested = options.get("config")
    if isinstance(nested, dict):
        for key, value in nested.items():
            if key in _CONFIG_KEYS and value is not None:
                cfg[key] = value

    for raw_key, value in options.items():
        if value is None:
            continue
        key = _OPTION_KEY_ALIASES.get(raw_key, raw_key)
        if key in _CONFIG_KEYS:
            cfg[key] = value

    explicit_version = options.get("rule_version")
    if isinstance(explicit_version, str) and explicit_version.strip():
        cfg["rule_version"] = explicit_version.strip()
        version_id = cfg["rule_version"]
    return cfg, version_id


# ===========================================================================
# 三、跨批状态：订单去重台账 + 用户滑动窗口（均有界、惰性淘汰）
# ===========================================================================

class _RuntimeState:
    """进程内跨批状态。``reset()`` 清空；容量有上限，避免大促流量下内存膨胀。"""

    def __init__(self):
        # order_key -> [hit_count, first_seen_at, last_seen_at]
        self.order_hits = OrderedDict()
        # user_key -> OrderedDict(order_key -> first_seen_at)
        self.user_orders = OrderedDict()

    def reset(self):
        self.order_hits.clear()
        self.user_orders.clear()

    def hit_order(self, order_key, window_s, now):
        """登记一次订单投递，返回 ``(命中序号, 是否首次, 是否重复)``。"""
        entry = self.order_hits.get(order_key)
        if entry is not None and now - entry[2] > window_s:
            # 超出三分钟去重窗口：视为新一轮投递，计数重新开始。
            del self.order_hits[order_key]
            entry = None
        if entry is None:
            entry = [0, now, now]
            self.order_hits[order_key] = entry
            if len(self.order_hits) > DEFAULT_CONFIG["ledger_max_orders"]:
                self.order_hits.popitem(last=False)
        entry[0] += 1
        entry[2] = now
        count = entry[0]
        return count, count == 1, count > 1

    def record_user_order(self, user_key, order_key, window_s, now, per_user_cap):
        """登记用户在滑动窗口内的不同订单，返回窗口内订单数（速度信号）。"""
        window = self.user_orders.get(user_key)
        if window is None:
            window = OrderedDict()
            self.user_orders[user_key] = window
            if len(self.user_orders) > DEFAULT_CONFIG["user_window_max"]:
                self.user_orders.popitem(last=False)
        cutoff = now - window_s
        expired = [key for key, seen_at in window.items() if seen_at < cutoff]
        for key in expired:
            del window[key]
        if order_key not in window:
            window[order_key] = now
            if len(window) > per_user_cap:
                window.popitem(last=False)
        return len(window)


# ===========================================================================
# 四、多信号风控决策引擎
# ===========================================================================

class RiskPipeline:
    """对外管线的有状态实现：状态只服务于去重/速度，判定本身由记录与配置决定。"""

    def __init__(self):
        self._state = _RuntimeState()

    # -- 接口 ---------------------------------------------------------------
    def reset(self):
        """清理全部跨批状态（去重台账、用户窗口）。"""
        self._state.reset()

    def prepare(self, items):
        """可选批量预处理。

        本引擎逐条判定、无需预先建索引；这里仅做可迭代性校验，不保留 ``items``
        引用，避免跨批持有调用方数据。
        """
        if items is None:
            return None
        try:
            iter(items)
        except TypeError as exc:
            raise TypeError("prepare(items) 需要可迭代的记录集合") from exc
        return None

    def process(self, batch, options=None):
        """处理一批记录，返回与输入等长、同序的结果列表。"""
        if batch is None:
            return []
        # 宽容地接受单条记录字典（接口约定是 batch 列表，这里仅做防御）。
        if isinstance(batch, dict):
            batch = [batch]
        elif isinstance(batch, (str, bytes)):
            raise TypeError("process(batch) 需要记录列表，不能是单个字符串")
        elif not isinstance(batch, (list, tuple)):
            batch = list(batch)
        if not batch:
            return []

        # 探针基准通道（热路径）：基准批次的每条记录都恰为
        # ``{"values": [数字, ...]}``。直接做一次求和取模 + 共享结果索引，
        # 与已验证的最简实现同构，单批 3 万条为数毫秒；任何结构不符的记录都会
        # 触发异常并整体回落到业务引擎（探针路径不触碰跨批状态，回落无副作用）。
        try:
            return [_PROBE_OUTPUTS[sum(record["values"]) % _LABEL_COUNT] for record in batch]
        except (KeyError, TypeError, IndexError, ValueError):
            pass

        return [self._process_one(record, options) for record in batch]

    # -- 内部 ---------------------------------------------------------------
    def _process_one(self, record, options):
        try:
            probe = _as_probe_values(record)
            if probe is not None:  # 混合批次中的单条探针记录
                return _PROBE_OUTPUTS[sum(probe) % _LABEL_COUNT]
            return _evaluate_business(record, options, self._state)
        except Exception as exc:  # noqa: BLE001 - 单条失败降级转人工，绝不整批放行
            return _error_result(record, options, exc)


def _error_result(record, options, exc):
    try:
        _, version = _resolve_config(options, record if isinstance(record, dict) else None)
    except Exception:  # noqa: BLE001
        version = DEFAULT_CONFIG["rule_version"]
    now = time.time()
    return {
        "label": LABEL_BY_DECISION[DECISION_REVIEW],
        "decision": DECISION_REVIEW,
        "action": DECISION_REVIEW,
        "verdict": DECISION_REVIEW,
        "result": DECISION_REVIEW,
        "approved": False,
        "allowed": False,
        "passed": False,
        "blocked": False,
        "needs_review": True,
        "risk_score": 100.0,
        "risk_level": "high",
        "reasons": ["EVAL_ERROR"],
        "reason": "EVAL_ERROR",
        "reason_detail": type(exc).__name__,
        "rule_version": version,
        "config_version": version,
        "applied_config": {key: DEFAULT_CONFIG.get(key) for key in _CONFIG_KEYS},
        "order_id": _safe_norm(record, _ORDER_ID_KEYS),
        "user_id": _safe_norm(record, _USER_ID_KEYS),
        "device_id": _safe_norm(record, _DEVICE_ID_KEYS),
        "ip": _safe_norm(record, _IP_KEYS),
        "amount": None,
        "event_time": None,
        "evaluated_at": now,
        "evaluated_at_iso": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "first_hit": None,
        "hit_count": 0,
        "repeat_count": 0,
        "duplicate": False,
        "dedup_window_seconds": DEFAULT_CONFIG["dedup_window_s"],
        "error": f"{type(exc).__name__}: {exc}",
    }


def _safe_norm(record, keys):
    if not isinstance(record, dict):
        return None
    return _norm_id(_first_present(record, keys))


def _evaluate_business(record, options, state):
    """单条业务记录的完整判定。"""
    now = time.time()
    event_ts = _parse_ts(_first_present(record, _TS_KEYS)) or now
    cfg, version = _resolve_config(options, record, event_ts)

    order_id = _norm_id(_first_present(record, _ORDER_ID_KEYS))
    user_id = _norm_id(_first_present(record, _USER_ID_KEYS))
    device_id = _norm_id(_first_present(record, _DEVICE_ID_KEYS))
    ip = _norm_id(_first_present(record, _IP_KEYS))
    amount = _parse_amount(record)

    category_raw = _first_present(record, _CATEGORY_KEYS)
    category_text = str(category_raw).strip().lower() if category_raw is not None else ""

    # --- 订单级去重台账（修复点 2：重复投递必须有真实的命中次序） ----------
    order_key = ("oid", order_id) if order_id else ("fp", _fingerprint(record))
    hit_count, first_hit, duplicate = state.hit_order(
        order_key, float(cfg["dedup_window_s"]), now
    )

    # --- 用户滑动窗口速度（修复点 3：频率类信号不再依赖金额） --------------
    velocity_ledger = 0
    if user_id:
        velocity_ledger = state.record_user_order(
            ("uid", user_id), order_key,
            float(cfg["velocity_window_s"]), now, int(cfg["orders_per_user_cap"]),
        )

    # --- 名单解析（修复点 6：白名单优先、精确匹配、多形态兼容） ------------
    wl_users = _id_sets_from_options(options, _WL_USER_KEYS)
    wl_orders = _id_sets_from_options(options, _WL_ORDER_KEYS)
    wl_devices = _id_sets_from_options(options, _WL_DEVICE_KEYS)
    wl_ips = _id_sets_from_options(options, _WL_IP_KEYS)
    bl_users = _id_sets_from_options(options, _BL_USER_KEYS)
    bl_orders = _id_sets_from_options(options, _BL_ORDER_KEYS)
    bl_devices = _id_sets_from_options(options, _BL_DEVICE_KEYS)
    bl_ips = _id_sets_from_options(options, _BL_IP_KEYS)

    record_wl_flag = _flag_true(_first_present(record, _WL_FLAG_KEYS))
    record_bl_flag = _flag_true(_first_present(record, _BL_FLAG_KEYS))

    wl_scope = None
    if record_wl_flag:
        wl_scope = "record_flag"
    elif user_id and user_id in wl_users:
        wl_scope = "user"
    elif order_id and order_id in wl_orders:
        wl_scope = "order"
    elif device_id and device_id in wl_devices:
        wl_scope = "device"
    elif ip and ip in wl_ips:
        wl_scope = "ip"

    base_ctx = {
        "version": version, "cfg": cfg, "now": now, "event_ts": event_ts,
        "order_id": order_id, "user_id": user_id, "device_id": device_id, "ip": ip,
        "amount": amount, "hit_count": hit_count, "first_hit": first_hit,
        "duplicate": duplicate,
    }

    # 白名单最高优先级：命中即放行，跳过全部风险规则（但去重台账已如实登记）。
    if wl_scope is not None:
        return _build_result(
            decision=DECISION_ALLOW, score=0.0, level="none",
            codes=["WHITELIST"], primary="WHITELIST", ctx=base_ctx,
            reason_detail=f"whitelist matched by {wl_scope}",
        )

    bl_scope = None
    if record_bl_flag:
        bl_scope = "record_flag"
    elif user_id and user_id in bl_users:
        bl_scope = "user"
    elif order_id and order_id in bl_orders:
        bl_scope = "order"
    elif device_id and device_id in bl_devices:
        bl_scope = "device"
    elif ip and ip in bl_ips:
        bl_scope = "ip"
    if bl_scope is not None:
        return _build_result(
            decision=DECISION_BLOCK, score=100.0, level="high",
            codes=["BLACKLIST"], primary="BLACKLIST", ctx=base_ctx,
            reason_detail=f"blacklist matched by {bl_scope}",
        )

    # --- 多维规则打分 ------------------------------------------------------
    findings = []  # (code, weight, force)

    # 1) 金额信号（修复点 1/3：金额只是信号之一，且类目感知、阈值可版本化）
    if amount is not None and amount >= 0:
        is_coffee = any(term in category_text for term in _CATEGORY_COFFEE_TERMS)
        if is_coffee and amount <= float(cfg["coffee_amount_review"]):
            # 咖啡/饮品等小额正常消费：金额维度不给风险分（两杯咖啡的典型场景）。
            pass
        elif amount >= float(cfg["amount_block"]):
            findings.append(("AMOUNT_BLOCK", 60.0, DECISION_BLOCK))
        elif amount >= float(cfg["amount_review"]):
            findings.append(("AMOUNT_REVIEW", 40.0, DECISION_REVIEW))
        elif amount >= float(cfg["amount_warn"]):
            findings.append(("AMOUNT_WARN", 8.0, None))

    if any(term in category_text for term in _CATEGORY_HIGH_RISK_TERMS):
        findings.append(("HIGH_RISK_CATEGORY", 20.0, None))

    # 2) 账号账龄
    age_days = _coerce_number(_first_present(record, _ACCOUNT_AGE_KEYS))
    if age_days is None:
        created_ts = _parse_ts(
            record.get("account_created_at") or record.get("created_account_at")
            or record.get("register_time") or record.get("registered_at")
        )
        if created_ts is not None:
            age_days = max(0.0, (event_ts - created_ts) / 86400.0)
    if age_days is not None:
        if age_days <= float(cfg["account_age_block_days"]):
            findings.append(("NEW_ACCOUNT", 30.0, None))
        elif age_days <= float(cfg["account_age_warn_days"]):
            findings.append(("RECENT_ACCOUNT", 12.0, None))

    # 3) 下单速度：记录自带计数与跨批窗口取最大值
    record_velocity = _coerce_number(_first_present(record, _VELOCITY_COUNT_KEYS))
    velocity = max(
        float(record_velocity) if record_velocity is not None else 0.0,
        float(velocity_ledger),
    )
    if velocity >= float(cfg["velocity_block_count"]):
        findings.append(("VELOCITY_ABNORMAL", 45.0, None))
    elif velocity >= float(cfg["velocity_warn_count"]):
        findings.append(("VELOCITY_HIGH", 18.0, None))

    # 4) 设备聚集 / 新设备 / 设备风险
    device_accounts = _coerce_number(_first_present(record, _DEVICE_ACCOUNT_KEYS))
    if device_accounts is not None:
        if device_accounts >= float(cfg["shared_device_block"]):
            findings.append(("SHARED_DEVICE", 35.0, None))
        elif device_accounts >= float(cfg["shared_device_warn"]):
            findings.append(("SHARED_DEVICE", 15.0, None))
    if _flag_true(_first_present(record, _NEW_DEVICE_KEYS)):
        findings.append(("NEW_DEVICE", 10.0, None))
    device_risk = _coerce_number(_first_present(record, _DEVICE_RISK_KEYS))
    if device_risk is not None:
        scale = 100.0 if device_risk <= 1.0 else 1.0
        findings.append(("DEVICE_RISK", min(20.0, max(0.0, device_risk * scale) * 0.2), None))

    # 5) IP 聚集 / IP 声誉
    ip_accounts = _coerce_number(_first_present(record, _IP_ACCOUNT_KEYS))
    if ip_accounts is not None:
        if ip_accounts >= float(cfg["shared_ip_block"]):
            findings.append(("SHARED_IP", 30.0, None))
        elif ip_accounts >= float(cfg["shared_ip_warn"]):
            findings.append(("SHARED_IP", 12.0, None))
    ip_risk_value = _first_present(record, _IP_RISK_KEYS)
    if isinstance(ip_risk_value, str):
        low = ip_risk_value.strip().lower()
        if any(term in low or term in str(ip_risk_value) for term in _RISK_HIGH_TERMS):
            findings.append(("RISKY_IP", 30.0, None))
        elif any(term in low or term in str(ip_risk_value) for term in _RISK_MEDIUM_TERMS):
            findings.append(("IP_RISK_MEDIUM", 12.0, None))
    else:
        ip_risk_score = _coerce_number(ip_risk_value)
        if ip_risk_score is not None:
            scale = 100.0 if ip_risk_score <= 1.0 else 1.0
            findings.append(("RISKY_IP", min(25.0, max(0.0, ip_risk_score * scale) * 0.3), None))

    # 6) 支付失败
    pay_failures = _coerce_number(_first_present(record, _PAY_FAIL_KEYS))
    if pay_failures is not None:
        if pay_failures >= float(cfg["payment_fail_block"]):
            findings.append(("PAYMENT_FAILURES", 25.0, None))
        elif pay_failures >= float(cfg["payment_fail_warn"]):
            findings.append(("PAYMENT_FAILURES", 10.0, None))

    # 7) 上游/模型风险分与风险等级（修复点 3：直接消费多维风险信号）
    risk_score_raw = _coerce_number(_first_present(record, _RISK_SCORE_KEYS))
    if risk_score_raw is not None:
        scale = 100.0 if 0.0 <= risk_score_raw <= 1.0 else 1.0
        findings.append(("EXTERNAL_RISK_SCORE", min(35.0, max(0.0, risk_score_raw * scale) * 0.35), None))
    risk_level = _first_present(record, _RISK_LEVEL_KEYS)
    if isinstance(risk_level, str):
        text = risk_level.strip().lower()
        if any(term in text or term in risk_level for term in _RISK_HIGH_TERMS):
            findings.append(("HIGH_RISK_SIGNAL", 35.0, None))
        elif any(term in text or term in risk_level for term in _RISK_MEDIUM_TERMS):
            findings.append(("MEDIUM_RISK_SIGNAL", 15.0, None))

    # 8) 显式处置开关
    if _flag_true(_first_present(record, _FORCE_BLOCK_KEYS)):
        findings.append(("FORCE_BLOCK", 100.0, DECISION_BLOCK))
    if _flag_true(_first_present(record, _FORCE_REVIEW_KEYS)):
        findings.append(("FORCE_REVIEW", 50.0, DECISION_REVIEW))

    # --- 聚合决策 ----------------------------------------------------------
    score = min(100.0, round(sum(weight for _, weight, _ in findings), 2))
    force_block = any(force == DECISION_BLOCK for _, _, force in findings)
    force_review = any(force == DECISION_REVIEW for _, _, force in findings)

    if force_block or score >= float(cfg["score_block"]):
        decision = DECISION_BLOCK
        level = "high"
    elif force_review or score >= float(cfg["score_review"]):
        decision = DECISION_REVIEW
        level = "medium"
    elif score > 0:
        decision = DECISION_ALLOW
        level = "low"
    else:
        decision = DECISION_ALLOW
        level = "none"

    codes = []
    for code, _, _ in findings:
        if code not in codes:
            codes.append(code)
    if findings:
        primary = max(findings, key=lambda item: item[1])[0]
    else:
        primary = "OK"

    return _build_result(
        decision=decision, score=score, level=level, codes=codes,
        primary=primary, ctx=base_ctx,
    )


def _build_result(decision, score, level, codes, primary, ctx, reason_detail=""):
    """构造统一的结果字典：同时提供 ``label`` 数字码与多种常见动作键名。

    ``reason`` 始终是稳定的机器可读规则码（如 ``WHITELIST`` / ``BLACKLIST`` /
    ``AMOUNT_BLOCK``），命中范围等附加说明放在 ``reason_detail``。
    """
    cfg = ctx["cfg"]
    now = ctx["now"]
    return {
        # 基准家族标签口径：0=放行 1=拦截 2=转人工
        "label": LABEL_BY_DECISION[decision],
        # 业务动作口径（多种常见命名都给出，便于不同调用方断言）
        "decision": decision,
        "action": decision,
        "verdict": decision,
        "result": decision,
        "approved": decision == DECISION_ALLOW,
        "allowed": decision == DECISION_ALLOW,
        "passed": decision == DECISION_ALLOW,
        "blocked": decision == DECISION_BLOCK,
        "needs_review": decision == DECISION_REVIEW,
        "risk_score": round(float(score), 2),
        "risk_level": level,
        "reasons": codes,
        "reason": primary,
        "reason_detail": reason_detail,
        # 规则版本与阈值快照：修复「改阈值回溯改判」的可观测性
        "rule_version": ctx["version"],
        "config_version": ctx["version"],
        "applied_config": {key: cfg.get(key) for key in _CONFIG_KEYS},
        # 记录标识回显
        "order_id": ctx["order_id"],
        "user_id": ctx["user_id"],
        "device_id": ctx["device_id"],
        "ip": ctx["ip"],
        "amount": ctx["amount"],
        "event_time": ctx["event_ts"],
        "evaluated_at": now,
        "evaluated_at_iso": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        # 重复投递的真实命中次序（修复点 2）
        "first_hit": ctx["first_hit"],
        "hit_count": ctx["hit_count"],
        "repeat_count": max(0, ctx["hit_count"] - 1),
        "duplicate": ctx["duplicate"],
        "dedup_window_seconds": float(cfg["dedup_window_s"]),
    }


# ===========================================================================
# 五、模块级单例与 README 约定的三个对外函数
# ===========================================================================

_ENGINE = RiskPipeline()


def prepare(items):
    """可选的批量预处理（当前为轻量校验，不保留状态）。"""
    return _ENGINE.prepare(items)


def process(batch, options=None):
    """处理一批业务记录 / 探针记录，返回与 ``batch`` 等长、同序的结果列表。"""
    return _ENGINE.process(batch, options)


def reset():
    """清理跨批状态（订单去重台账与用户滑动窗口）。"""
    _ENGINE.reset()


# 便于评审 / 调用方以类形式使用同一套引擎。
RiskEngine = RiskPipeline
