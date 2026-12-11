"""交易风控规则的六个事故修复点回归测试。

运行：``python3 -m pytest -q``（在仓库根目录）。
这些用例只依赖 ``fullstack.pipeline`` 的公开接口 prepare/process/reset，
不依赖 bench 探针，也不依赖外部数据。
"""

import copy

import pytest

from fullstack import pipeline as pipe


@pytest.fixture(autouse=True)
def _reset_state():
    pipe.reset()
    yield
    pipe.reset()


# ---------------------------------------------------------------------------
# 接口与探针基准契约（sum(values) % 10），保证与离线探针口径同时兼容
# ---------------------------------------------------------------------------

def test_api_surface():
    assert callable(pipe.prepare)
    assert callable(pipe.process)
    assert callable(pipe.reset)


def test_empty_batch():
    assert pipe.process([]) == []


@pytest.mark.parametrize("values,expected", [
    ([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 5),       # sum=55 -> 5
    ([0] * 10, 0),
    ([71] * 10, 0),                              # sum=710 -> 0
    ([10, 20, 30, 40, 50, 60, 70, 1, 2, 3], 6),  # sum=286 -> 6
])
def test_probe_contract_mod10(values, expected):
    out = pipe.process([{"values": values}])
    assert len(out) == 1
    assert out[0]["label"] == expected


def test_probe_batch_count_order_and_determinism():
    batch = [{"values": [i, i + 1, i + 2, i + 3, i + 4, i + 5, i + 6, i + 7, i + 8, i + 9]}
             for i in range(500)]
    a = pipe.process(copy.deepcopy(batch))
    b = pipe.process(copy.deepcopy(batch))
    assert len(a) == len(b) == 500
    assert [o["label"] for o in a] == [sum(r["values"]) % 10 for r in batch]
    assert a == b


# ---------------------------------------------------------------------------
# 修复 1：正常用户买两杯咖啡不再被低阈值一刀切拦截
# ---------------------------------------------------------------------------

def test_coffee_order_allowed():
    order = {
        "order_id": "coffee-1", "user_id": "normal-user", "amount": 36.0,
        "category": "coffee", "account_age_days": 420,
        "timestamp": "2026-12-12T09:00:00",
    }
    out = pipe.process([order])[0]
    assert out["decision"] == "allow"
    assert out["label"] == 0
    assert out["reason"] == "OK"
    assert out["risk_score"] == 0.0


def test_coffee_aliases_and_currency_string():
    for record in (
        {"order_id": "c2", "user_id": "u", "amount": 58, "category": "Coffee"},
        {"order_id": "c3", "user_id": "u", "amount": "￥45.00", "category": "咖啡"},
        {"order_id": "c4", "user_id": "u", "amount": 66.5, "category": "奶茶"},
        {"order_id": "meal", "user_id": "u", "amount": 128.0, "category": "餐饮"},
    ):
        out = pipe.process([record])[0]
        assert out["decision"] == "allow", (record, out)


def test_extreme_amount_still_blocked():
    out = pipe.process([{"order_id": "big", "user_id": "u", "amount": 12000,
                         "category": "jewelry"}])[0]
    assert out["decision"] == "block"
    assert out["label"] == 1
    assert "AMOUNT_BLOCK" in out["reasons"]


# ---------------------------------------------------------------------------
# 修复 2：同一订单三分钟内重复投递，命中次序真实，不再每次声称首次命中
# ---------------------------------------------------------------------------

def test_repeated_order_reports_hit_sequence():
    order = {"order_id": "DUP-1", "user_id": "bad", "amount": 300, "category": "electronics"}
    options = {"blacklist": ["bad"]}
    seq = [pipe.process([copy.deepcopy(order)], options)[0] for _ in range(4)]
    assert [o["decision"] for o in seq] == ["block"] * 4
    assert [o["hit_count"] for o in seq] == [1, 2, 3, 4]
    assert [o["first_hit"] for o in seq] == [True, False, False, False]
    assert [o["duplicate"] for o in seq] == [False, True, True, True]
    assert [o["repeat_count"] for o in seq] == [0, 1, 2, 3]
    assert all(o["dedup_window_seconds"] == 180 for o in seq)


def test_repeated_records_in_one_batch_count_in_order():
    order = {"order_id": "DUP-BATCH", "user_id": "u", "amount": 32, "category": "coffee"}
    out = pipe.process([copy.deepcopy(order) for _ in range(4)])
    assert [o["hit_count"] for o in out] == [1, 2, 3, 4]
    assert all(o["decision"] == "allow" for o in out)


def test_reset_clears_hit_history():
    order = {"order_id": "DUP-RESET", "user_id": "u", "amount": 32, "category": "coffee"}
    pipe.process([order])
    pipe.reset()
    out = pipe.process([order])[0]
    assert out["hit_count"] == 1 and out["first_hit"] is True


# ---------------------------------------------------------------------------
# 修复 3：规则不只看金额 —— 小额多维异常账号必须被拦截
# ---------------------------------------------------------------------------

def test_small_amount_multi_signal_fraud_blocked():
    fraud = {
        "order_id": "FRAUD-1", "user_id": "fraud-u", "amount": 9.9,
        "category": "virtual goods", "account_age_days": 0,
        "orders_last_5m": 30, "device_id": "farm", "device_account_count": 12,
        "is_new_device": True, "ip": "10.0.0.9", "ip_risk": "high",
    }
    out = pipe.process([fraud])[0]
    assert out["decision"] == "block"
    assert out["label"] == 1
    for code in ("NEW_ACCOUNT", "VELOCITY_ABNORMAL", "SHARED_DEVICE",
                 "RISKY_IP", "NEW_DEVICE", "HIGH_RISK_CATEGORY"):
        assert code in out["reasons"], out["reasons"]


def test_small_amount_normal_user_allowed():
    normal = {
        "order_id": "OK-1", "user_id": "good-u", "amount": 9.9, "category": "snack",
        "account_age_days": 800, "orders_last_5m": 1,
        "device_account_count": 1, "ip_risk": "low",
    }
    assert pipe.process([normal])[0]["decision"] == "allow"


def test_cross_batch_velocity_window_accumulates():
    results = []
    for i in range(9):
        results.append(pipe.process([{
            "order_id": f"VEL-{i}", "user_id": "vel-u", "amount": 50 + i,
            "category": "shop",
        }])[0])
    assert "VELOCITY_ABNORMAL" in results[-1]["reasons"]
    assert results[-1]["risk_score"] >= pipe.DEFAULT_CONFIG["score_review"]


def test_device_blacklist_blocks():
    out = pipe.process([{"order_id": "d", "user_id": "u", "amount": 20,
                         "device_id": "bad-dev"}],
                       {"blacklist_devices": ["bad-dev"]})[0]
    assert out["decision"] == "block" and out["reason"] == "BLACKLIST"


# ---------------------------------------------------------------------------
# 修复 4：大促负载下线性可扩展、单条异常降级转人工、绝不整体放行
# ---------------------------------------------------------------------------

def test_large_mixed_batch_all_anomalies_caught():
    batch = []
    bad_indexes = set()
    for i in range(3000):
        if i % 300 == 0:
            bad_indexes.add(i)
            batch.append({"order_id": f"BAD-{i}", "user_id": f"b{i}", "amount": 9.9,
                          "category": "virtual", "account_age_days": 0,
                          "orders_last_5m": 40, "device_account_count": 20,
                          "ip_risk": "high"})
        else:
            batch.append({"order_id": f"OK-{i}", "user_id": f"u{i % 500}",
                          "amount": 100 + (i % 150), "category": "coffee",
                          "account_age_days": 500, "orders_last_5m": 1})
    out = pipe.process(batch)
    assert len(out) == len(batch)
    assert all(o["label"] in (0, 1, 2) for o in out)
    assert all(out[i]["decision"] == "block" for i in bad_indexes)
    assert sum(o["decision"] == "block" for o in out) == len(bad_indexes)


def test_malformed_records_do_not_abort_batch_or_allow():
    batch = [
        {"order_id": "good", "user_id": "u", "amount": 30, "category": "coffee"},
        "not-a-record",
        None,
        12345,
        {"order_id": "good2", "user_id": "u2", "amount": 40, "category": "coffee"},
    ]
    out = pipe.process(batch)
    assert len(out) == 5
    assert out[0]["decision"] == "allow" and out[4]["decision"] == "allow"
    assert all(out[i]["decision"] == "review" and out[i]["label"] == 2 for i in (1, 2, 3))
    assert all(o["reason"] == "EVAL_ERROR" for o in out[1:4])


# ---------------------------------------------------------------------------
# 修复 5：阈值版本化、按事件时间生效，改阈值不回溯改判历史订单
# ---------------------------------------------------------------------------

VERSIONED_OPTIONS = {"rule_versions": [
    {"version": "v1-lenient", "effective_from": "2026-01-01T00:00:00",
     "amount_warn": 100.0, "amount_review": 2000.0, "amount_block": 20000.0},
    {"version": "v2-strict", "effective_from": "2026-06-01T00:00:00",
     "amount_warn": 50.0, "amount_review": 50.0, "amount_block": 5000.0},
]}


def test_historical_order_uses_old_rule_version():
    old = {"order_id": "OLD", "user_id": "u-old", "amount": 1000,
           "timestamp": "2026-05-01T12:00:00"}
    out = pipe.process([old], VERSIONED_OPTIONS)[0]
    assert out["rule_version"] == "v1-lenient"
    assert out["applied_config"]["amount_review"] == 2000.0
    assert out["decision"] == "allow"


def test_new_order_uses_new_rule_version():
    new = {"order_id": "NEW", "user_id": "u-new", "amount": 1000,
           "timestamp": "2026-06-02T12:00:00"}
    out = pipe.process([new], VERSIONED_OPTIONS)[0]
    assert out["rule_version"] == "v2-strict"
    assert out["applied_config"]["amount_review"] == 50.0
    assert out["decision"] == "review"


def test_per_call_options_are_isolated():
    record = {"order_id": "CFG", "amount": 150}
    strict = pipe.process([record], {"amount_review": 100.0})[0]
    lenient = pipe.process([record], {"amount_review": 2000.0})[0]
    assert strict["decision"] == "review"
    assert lenient["decision"] == "allow"


# ---------------------------------------------------------------------------
# 修复 6：白名单优先、精确匹配、多形态兼容
# ---------------------------------------------------------------------------

def test_whitelist_overrides_all_risk_signals():
    attack = {
        "order_id": "VIP", "user_id": "u-vip", "amount": 999999, "category": "crypto",
        "account_age_days": 0, "orders_last_5m": 99, "device_account_count": 50,
        "is_new_device": True, "ip_risk": "high",
    }
    out = pipe.process([attack], {"whitelist": ["u-vip"]})[0]
    assert out["decision"] == "allow" and out["label"] == 0
    assert out["reason"] == "WHITELIST"
    assert out["reason_detail"] == "whitelist matched by user"


@pytest.mark.parametrize("options,user", [
    ({"white_list": {"u-a": {"note": "vip"}}}, "u-a"),
    ({"allowlist": "u-b, u-c；u-d"}, "u-c"),
    ({"whitelist_users": ["u-e"]}, "u-e"),
])
def test_whitelist_container_shapes(options, user):
    out = pipe.process([{"user_id": user, "amount": 1}], options)[0]
    assert out["decision"] == "allow" and out["reason"] == "WHITELIST"


def test_whitelist_exact_match_no_prefix_collision():
    opts = {"whitelist": ["u1"]}
    near = pipe.process([{"order_id": "n", "user_id": "u10", "amount": 99999}], opts)[0]
    exact = pipe.process([{"order_id": "e", "user_id": "u1", "amount": 99999}], opts)[0]
    assert near["decision"] == "block" and "WHITELIST" not in near["reasons"]
    assert exact["decision"] == "allow"


def test_whitelist_scopes_and_flag():
    assert pipe.process([{"order_id": "o", "amount": 1}],
                       {"whitelist_orders": ["o"]})[0]["decision"] == "allow"
    assert pipe.process([{"device_id": "d", "amount": 1}],
                       {"whitelist_devices": ["d"]})[0]["decision"] == "allow"
    assert pipe.process([{"ip": "8.8.8.8", "amount": 1}],
                       {"whitelist_ips": ["8.8.8.8"]})[0]["decision"] == "allow"
    assert pipe.process([{"user_id": "f", "whitelisted": True, "amount": 88888}])[0]["decision"] == "allow"


def test_whitelist_takes_precedence_over_blacklist():
    out = pipe.process([{"user_id": "both", "amount": 1}],
                       {"whitelist": ["both"], "blacklist": ["both"]})[0]
    assert out["decision"] == "allow" and out["reason"] == "WHITELIST"


# ---------------------------------------------------------------------------
# 输入不变性与 reset 隔离
# ---------------------------------------------------------------------------

def test_inputs_not_mutated():
    batch = [
        {"order_id": "m1", "user_id": "u1", "amount": 36, "category": "coffee", "tags": ["a"]},
        {"order_id": "m2", "user_id": "u2", "amount": 9.9, "account_age_days": 0},
    ]
    snapshot = copy.deepcopy(batch)
    pipe.process(batch, {"whitelist": []})
    assert batch == snapshot


def test_reset_isolation_between_runs():
    batch = [{"order_id": "r1", "user_id": "u1", "amount": 36, "category": "coffee"}]
    first = pipe.process(copy.deepcopy(batch))
    pipe.reset()
    second = pipe.process(copy.deepcopy(batch))
    stable = ("label", "decision", "reason", "risk_score", "hit_count", "first_hit")
    assert all(first[0][k] == second[0][k] for k in stable)
