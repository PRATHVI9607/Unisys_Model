import lightgbm as lgb
import numpy as np
import pytest

from kubeheal.ml.bundle import LIVE_NONE, ModelBundle, nan_blind
from kubeheal.ml.conformal import calibrate, prediction_sets

FEATURES = ["a", "b", "c"]
LABELS = ["benign", "degradation", "critical"]


def _data(n: int, rng: np.random.Generator):
    x = rng.normal(size=(n, 3))
    y = np.digitize(x[:, 0] + 0.5 * x[:, 1] + rng.normal(scale=0.7, size=n), [-0.5, 0.8])
    return x, y


@pytest.fixture(scope="module")
def bundle() -> ModelBundle:
    rng = np.random.default_rng(0)
    x, y = _data(3000, rng)
    booster = lgb.train({"objective": "multiclass", "num_class": 3, "verbose": -1, "num_threads": 1, "seed": 0},
                        lgb.Dataset(x[:2000], y[:2000], feature_name=FEATURES), num_boost_round=40)
    q = calibrate(booster.predict(x[2000:]), y[2000:], alpha=0.1)
    return ModelBundle(booster, {"task": "health", "version": "test-1", "labels": LABELS, "class_risk": [0.05, 0.6, 0.95],
                                 "features": FEATURES, "alpha": 0.1, "conformal_q": q, "metrics": {}, "data": {},
                                 "created_at": "now"})


def test_roundtrip(bundle, tmp_path):
    bundle.save(tmp_path)
    loaded = ModelBundle.load(tmp_path)
    row = {"a": 1.2, "b": -0.3, "c": 0.0}
    assert loaded.predict(row).probabilities == pytest.approx(bundle.predict(row).probabilities)
    assert loaded.meta == bundle.meta


def test_load_rejects_mismatched_meta(bundle, tmp_path):
    bundle.save(tmp_path)
    (tmp_path / "meta.json").write_text((tmp_path / "meta.json").read_text().replace('"c"', '"zzz"'))
    with pytest.raises(ValueError):
        ModelBundle.load(tmp_path)


def test_prediction_fields(bundle):
    p = bundle.predict({"a": 3.0, "b": 2.0, "c": 0.1})
    assert p.label == "critical" and p.model_version == "test-1"
    assert sum(p.probabilities.values()) == pytest.approx(1.0)
    assert p.risk == pytest.approx(sum(p.probabilities[lbl] * r for lbl, r in zip(LABELS, [0.05, 0.6, 0.95], strict=True)))
    assert p.uncertain == (len(p.prediction_set) != 1)
    assert 0 < len(p.top_factors) <= 5 and p.top_factors[0].feature == "a"
    assert p.top_factors[0].value == 3.0


def test_shap_contributions_are_exact(bundle):
    x = np.array([[0.4, -1.0, 2.0]])
    contrib = bundle.booster.predict(x, pred_contrib=True).reshape(3, -1)
    raw = bundle.booster.predict(x, raw_score=True)[0]
    assert contrib.sum(axis=1) == pytest.approx(raw)   # TreeSHAP + bias == raw margin per class


def test_unknown_feature_raises(bundle):
    with pytest.raises(ValueError, match="unknown"):
        bundle.predict({"a": 1.0, "bogus": 2.0})


def test_missing_features_are_nan_not_zero(bundle):
    p = bundle.predict({"a": None})
    assert p.label in LABELS
    assert all(f.value is None for f in p.top_factors if f.feature in ("a", "b", "c"))
    assert np.isnan(bundle.matrix([{"a": None, "b": float("inf")}])).all()


def test_conformal_coverage_roughly_holds():
    rng = np.random.default_rng(1)
    x, y = _data(9000, rng)
    booster = lgb.train({"objective": "multiclass", "num_class": 3, "verbose": -1, "num_threads": 1, "seed": 0},
                        lgb.Dataset(x[:3000], y[:3000]), num_boost_round=40)
    for alpha in (0.05, 0.1, 0.2):
        q = calibrate(booster.predict(x[3000:6000]), y[3000:6000], alpha)
        sets = prediction_sets(booster.predict(x[6000:]), q)
        coverage = sets[np.arange(3000), y[6000:]].mean()
        assert 1 - alpha - 0.03 <= coverage <= 1 - alpha + 0.04, (alpha, coverage)


def test_calibrate_with_too_few_points_covers_everything():
    assert calibrate(np.array([[0.9, 0.1]]), np.array([0]), alpha=0.1) == 1.0


def test_calibrate_is_the_finite_sample_rank():
    # q = the ceil((n+1)(1-alpha))-th smallest score (n=19, alpha=0.1 → 18th), not one rank higher.
    scores = np.arange(1, 20) / 20
    probs = np.stack([1 - scores, scores], axis=1)
    assert calibrate(probs, np.zeros(19, int), alpha=0.1) == pytest.approx(scores[17])


def test_batch_matches_single_rows(bundle):
    rows = [{"a": 3.0, "b": 2.0, "c": 0.1}, {"a": -2.0, "b": None}, {}, {"a": 0.3, "b": -0.4, "c": 1.0}]
    batch = bundle.predict_batch(rows)
    for row, b in zip(rows, batch, strict=True):
        s = bundle.predict(row)
        assert (b.label, b.prediction_set, b.top_factors) == (s.label, s.prediction_set, s.top_factors)
        assert b.risk == pytest.approx(s.risk) and b.probabilities == pytest.approx(s.probabilities)
    assert bundle.predict_batch([]) == []


def test_only_rows_at_or_above_explain_risk_get_factors(bundle):
    rows = [{"a": 3.0, "b": 2.0, "c": 0.1}, {"a": -3.0, "b": -2.0, "c": 0.0}, {"a": 1.0, "b": 0.5}]
    full = bundle.predict_batch(rows)
    cut = sorted(p.risk for p in full)[1]                     # explain the two riskiest rows only
    part = bundle.predict_batch(rows, explain_risk=cut)
    for f, p in zip(full, part, strict=True):
        assert (p.label, p.prediction_set) == (f.label, f.prediction_set) and p.risk == pytest.approx(f.risk, abs=1e-9)
        assert p.top_factors == (f.top_factors if f.risk >= cut else [])
    assert sum(not p.top_factors for p in part) == 1
    assert bundle.predict_batch(rows, explain_risk=2.0)[0].top_factors == []   # nothing explained


def test_class_booster_explain_equals_full_pred_contrib(bundle):
    rng = np.random.default_rng(3)
    rows = [dict(zip(FEATURES, r, strict=True)) for r in rng.normal(size=(64, 3)) * 3]
    x = bundle.matrix(rows)
    probs = bundle.booster.predict(x)
    contribs = bundle._explained(x, np.arange(64), probs)
    full = bundle.booster.predict(x, pred_contrib=True).reshape(64, 3, -1)   # all-class pass: the exact reference
    for i, c in contribs.items():
        np.testing.assert_allclose(c, full[i, probs[i].argmax(), :-1], atol=1e-9)


def test_prediction_sets_floor_keeps_confident_labels_only():
    assert prediction_sets(np.array([[0.9999, 0.00005, 0.00005]]), q=3e-5).tolist() == [[True, False, False]]
    sets = prediction_sets(np.array([[0.5, 0.3, 0.2]]), q=0.356)   # q < 0.5 and p_max < 0.95: empty -> uncertain
    assert sets.sum() == 0
    assert prediction_sets(np.array([[0.7, 0.4, 0.1]]), q=0.7).tolist() == [[True, True, False]]   # q above floor: plain LAC


def test_nan_blind_flags_features_trained_without_nan(bundle):
    assert nan_blind(bundle.booster, FEATURES) == FEATURES          # no NaN in training: None would score as 0
    rng = np.random.default_rng(1)
    x, y = _data(2000, rng)
    x[rng.random(2000) < 0.3, 0] = np.nan
    booster = lgb.train({"objective": "multiclass", "num_class": 3, "verbose": -1, "num_threads": 1},
                        lgb.Dataset(x, y, feature_name=FEATURES), num_boost_round=20)
    assert nan_blind(booster, FEATURES) == ["b", "c"]


def test_live_none_lists_name_real_features():
    from kubeheal.features.health import HEALTH_FEATURES
    from kubeheal.features.security import SECURITY_FEATURES

    assert set(LIVE_NONE["health"]) <= set(HEALTH_FEATURES) and set(LIVE_NONE["security"]) <= set(SECURITY_FEATURES)


def test_explanations_fall_back_to_full_pred_contrib_when_model_text_is_unparseable(bundle, monkeypatch, caplog):
    rng = np.random.default_rng(4)
    rows = [dict(zip(FEATURES, r, strict=True)) for r in rng.normal(size=(16, 3)) * 3]
    want = bundle.predict_batch(rows)
    broken = ModelBundle(bundle.booster, bundle.meta)
    monkeypatch.setattr(type(bundle.booster), "model_to_string", lambda self, *a, **k: "garbage", raising=False)
    got = broken.predict_batch(rows)
    broken.predict_batch(rows)
    assert [p.probabilities for p in got] == [p.probabilities for p in want]
    for g, w in zip(got, want, strict=True):
        assert [f.feature for f in g.top_factors] == [f.feature for f in w.top_factors]
        assert [f.contribution for f in g.top_factors] == pytest.approx([f.contribution for f in w.top_factors])
    assert sum("per-class explanation unavailable" in r.message for r in caplog.records) == 1
