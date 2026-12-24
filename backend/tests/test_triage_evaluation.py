import pytest

from scripts.evaluate_triage import evaluate


def test_separate_missed_threats_from_unresolved_and_reject_demo(tmp_path):
    queue = tmp_path / "queue.csv"
    labels = tmp_path / "labels.csv"
    queue.write_text("""ID,Mode,Type,Severity,Verdict,Decision
1,Local,Incident,P3,Inconclusive,Investigate
2,Hybrid,Incident,P4,Likely false positive,Pending
3,Hybrid,Incident,P3,Suspicious,Pending
4,Local,Incident,P4,Likely benign,Pending
5,Local,Incident,P3,Inconclusive,Pending
6,Demo,Incident,P3,Malicious,Pending
7,Hybrid,Incident,P3,Malicious,Pending
""")
    labels.write_text("ID,Label\n1,Threat\n2,Threat\n3,Benign\n4,Benign\n7,Threat\n")
    result = evaluate(queue, labels)
    assert result["eligible_unlabeled"] == 1 and result["excluded"] == 1
    assert result["overall"] == {
        "labeled": 5,
        "inconclusive": 1,
        "threats_unresolved": 1,
        "coverage_pct": 80,
        "threats_recommended_benign": 1,
        "benign_recommended_threat": 1,
        "accuracy_on_conclusive_pct": 50,
    }
    labels.write_text("ID,Label\n1,Threat\n")
    result = evaluate(queue, labels)
    assert result["overall"]["accuracy_on_conclusive_pct"] is None
    assert result["P4"]["coverage_pct"] is None
    for invalid in ["6,Threat", "0,Threat", "2,Malicious", "2,Threat\n2,Benign"]:
        labels.write_text("ID,Label\n" + invalid + "\n")
        with pytest.raises(ValueError):
            evaluate(queue, labels)
