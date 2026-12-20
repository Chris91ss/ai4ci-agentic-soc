import numpy as np
import pytest

from agentic_soc.evaluation.deeplog import (
    HISTORY,
    PAD,
    UNKNOWN,
    Launches,
    excess,
    inputs_for,
    misses,
    per_window,
    score,
    threshold_at,
    train,
)


def _launches(keys: np.ndarray, inputs: np.ndarray | None = None) -> Launches:
    return Launches(
        [f"e{i}" for i in range(len(keys))],
        inputs_for([keys]) if inputs is None else inputs,
        keys,
        np.zeros(len(keys), dtype=np.int64),
    )


def test_each_launch_sees_only_the_launches_before_it_on_its_own_host():
    inputs = inputs_for([np.array([5, 6, 7]), np.array([8])])
    assert inputs.shape == (4, HISTORY)
    assert (inputs[0] == PAD).all()
    assert inputs[2, -2:].tolist() == [5, 6] and (inputs[2, :-2] == PAD).all()
    assert (inputs[3] == PAD).all()


def test_a_window_counts_each_launch_key_once():
    launches = _launches(np.array([5, 5, 6, UNKNOWN]), np.zeros((4, HISTORY), dtype=np.int64))
    bits, ranks = np.array([1.0, 9.0, 3.0, 20.0]), np.array([1, 12, 2, 117])
    windows = per_window([["e0", "e1", "e2"], ["e3", "not-a-process"]], launches, bits, ranks)
    assert misses(windows, 9).tolist() == [1.0, 1.0]
    assert excess(windows, 4.0).tolist() == [5.0, 16.0]


def test_windows_that_score_zero_never_alert():
    assert threshold_at(np.zeros(10_000)) > 0


def test_the_lstm_flags_a_launch_out_of_its_usual_order():
    pytest.importorskip("torch")
    net, stats = train(
        _launches(np.tile([2, 3, 4], 400)), vocabulary=5, epochs=15, learning_rate=0.01
    )
    assert stats["loss"][-1] < stats["loss"][0]
    bits, ranks = score(net, _launches(np.array([2, 3, 4, 2, 3, 4, 2, 4, UNKNOWN])))
    assert ranks[5] == 1 and ranks[7] > 1 and ranks[8] > 1
    assert bits[7] > bits[5] + 3
